"""Offline encrypted checkpoint storage primitive; no live capture or activation.

Only call with an isolated repository, a stopped/fenced native engine and
an already captured opaque archive. The witness must independently approve
the complete resulting refs on both replicas. An old signed anchor alone
is not authority: read current status twice from the independent witness.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from contextlib import ExitStack

from git_integrity import IntegrityError, refs, scan, git as transfer_git
from recovery_crypto import RecoveryError, canonical, decode, digest, read
from sync_checkpoint_state import capture_archive, verify_state, engine_version, parse_archive
from worktree_integrity import verify as verify_worktree
from diagnose_replicas import prepare_worktree_commit
from recovery_witness import require

from anchored_git import (MAIN, TENANT, command, git, current, anchored_manifest,
                          encrypt, stage_blob, publish_existing_refs)
BLOB = "sync-checkpoint.v1.age"
# Development limit; production needs measured, bounded streaming chunks.
MAX_PAYLOAD = 32 * 1024 * 1024
MAX_ENVELOPE = MAX_PAYLOAD + 64 * 1024


def encode(payload, tenant, anchor, manifest, version, recipients):
    require(isinstance(payload,bytes) and 0<len(payload)<=MAX_PAYLOAD,
            "checkpoint_payload_size")
    require(isinstance(version,str) and re.fullmatch(r"[A-Za-z0-9._+-]{1,80}",version),
            "checkpoint_engine_version")
    header = {"schema":1,"kind":"native_sync_checkpoint","tenant":tenant,
              "generation":anchor["generation"]+1,"previousAnchor":digest(anchor),
              "main":manifest[MAIN],"tenantParent":manifest[TENANT],
              "engineVersion":version,"payloadBytes":len(payload),
              "payloadSha256":hashlib.sha256(payload).hexdigest()}
    encrypted = encrypt(canonical(header)+b"\n"+payload, recipients)
    require(0<len(encrypted)<=MAX_ENVELOPE,"checkpoint_ciphertext_size")
    return encrypted


def stage(repo, api, public, tenant, version, recipients, payload):
    """Append a candidate to isolated Git; never push, anchor or start a writer.

    Failure after local ref update leaves an unanchored candidate. Do not
    retry by resetting refs; compare the exact candidate during reconciliation.
    """
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api,public,tenant)
    manifest = anchored_manifest(repo,snap)
    return stage_payload(repo,anchor,manifest,tenant,version,recipients,payload,
                         lambda: current(api,public,tenant)==(anchor,snap))


def stage_payload(repo,anchor,manifest,tenant,version,recipients,payload,check,
                  *, main_candidate=None):
    bound = {**manifest, MAIN: main_candidate} if main_candidate is not None else manifest
    encrypted = encode(payload,tenant,anchor,bound,version,recipients)
    commit, expected = stage_blob(repo, manifest, BLOB, encrypted,
                                  "Encrypted native Sync checkpoint candidate",check,
                                  main_candidate=main_candidate)
    return {"generation":anchor["generation"]+1,"refs":expected,
            "checkpointCommit":commit,"nativeIndexVerified":False,"activationAllowed":False}


def load(repo, api, public, tenant, version, age_key):
    """Read only the exact current, independently witnessed checkpoint.

    Returns opaque bytes for a future offline validator, never extracts or
    writes native state. A later generation with no fresh checkpoint blocks.
    """
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api,public,tenant)
    manifest = anchored_manifest(repo,snap)
    payload = read_at_anchor(repo, anchor, manifest, tenant, version, age_key)
    require(refs(repo)==manifest and current(api,public,tenant)==(anchor,snap),
            "checkpoint_state_changed")
    return payload


def read_at_anchor(repo, anchor, manifest, tenant, version, age_key):
    """Internal read primitive. Caller authenticates *current* witness first
    and rechecks it afterwards (frozen load or enrolled host publisher).
    Not a standalone authority; never accept an operator-supplied old anchor.
    """
    require(refs(repo)==manifest, "checkpoint_anchor_manifest_mismatch")
    payload=read_bound_checkpoint(repo,anchor,manifest,tenant,version,age_key)
    require(refs(repo)==manifest, "checkpoint_state_changed")
    return payload


def read_bound_checkpoint(repo, anchor, manifest, tenant, version, age_key, *, git_read=git):
    # Also used before the receiving role's ref CAS; the objects are already
    # fetched but the previous generation remains published.
    require(anchor.get("tenant")==tenant and anchor.get("refsDigest")==digest(manifest),
            "checkpoint_anchor_manifest_mismatch")
    obj = manifest[TENANT]+":"+BLOB
    require(git_read(repo,"cat-file","-t",obj).strip()==b"blob","checkpoint_not_blob")
    size = int(git_read(repo,"cat-file","-s",obj))
    require(0<size<=MAX_ENVELOPE,"checkpoint_ciphertext_size")
    encrypted = git_read(repo,"cat-file","blob",obj)
    require(len(encrypted)==size,"checkpoint_ciphertext_size")
    raw = command(["age","-d","-i",str(age_key)],data=encrypted)
    header_raw, sep, payload = raw.partition(b"\n")
    require(sep and len(header_raw)<=8192 and 0<len(payload)<=MAX_PAYLOAD,
            "checkpoint_invalid_envelope")
    header = decode(header_raw)
    parents = git_read(repo,"rev-list","--parents","-n","1",manifest[TENANT]).decode().split()
    require(len(parents)==2,"checkpoint_requires_single_parent")
    expected = {"schema":1,"kind":"native_sync_checkpoint","tenant":tenant,
                "generation":anchor["generation"],"previousAnchor":anchor["previousDigest"],
                "main":manifest[MAIN],"tenantParent":parents[1],
                "engineVersion":version,"payloadBytes":len(payload),
                "payloadSha256":hashlib.sha256(payload).hexdigest()}
    require(header==expected and header_raw==canonical(expected),
            "checkpoint_binding_mismatch")
    return payload


def initial_identity(payload, version):
    """Independently inspect the empty native archive without extracting it."""
    import io
    import tarfile
    from sync_identity import DEVICE_ID, validate_config
    raw, metadata, description = parse_archive(payload, version)
    require(not metadata, "account_sync_requires_empty_main")
    values = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for name in ("config.xml", "cert.pem", "key.pem"):
            member = archive.getmember("home/"+name)
            require(member.isfile() and 0<member.size<=4*1024*1024,
                    "invalid_sync_identity_size")
            values[name] = archive.extractfile(member).read()
    xml = values["config.xml"].decode("utf-8", errors="strict")
    require("<!DOCTYPE" not in xml.upper() and "<!ENTITY" not in xml.upper(),
            "unsupported_identity_xml")
    devices = ET.fromstring(xml).findall("device")
    require(len(devices)==1 and DEVICE_ID.fullmatch(devices[0].get("id","")),
            "invalid_initial_sync_device")
    cfg = {"deviceId":devices[0].get("id"),"folderId":"notes"}
    validate_config(values["config.xml"],cfg)
    return ({**description, **cfg, "payloadSha256":hashlib.sha256(payload).hexdigest(),
             "identitySha256":{n:hashlib.sha256(v).hexdigest() for n,v in values.items()}},
            values["config.xml"])


def initial_summary(payload, version):
    return initial_identity(payload, version)[0]


def initial_runtime_credentials(config_xml, technical):
    """Project only the required native runtime credentials, never user keys."""
    from tenant_config import validate_technical
    validate_technical(technical)
    # initial_identity has already validated the XML, including absence of
    # plaintext folder keys. Retain the same explicit parser guard here.
    xml=config_xml.decode("utf-8")
    require("<!DOCTYPE" not in xml.upper() and "<!ENTITY" not in xml.upper(),
            "unsupported_identity_xml")
    keys=ET.fromstring(xml).findall("gui/apikey")
    require(len(keys)==1 and isinstance(keys[0].text,str)
            and re.fullmatch(r"[A-Za-z0-9_-]{16,128}",keys[0].text),
            "account_runtime_sync_key_invalid")
    passwords=technical["historyPasswords"]
    return {"api-key":keys[0].text,"admin-pass":passwords["archive"],
            "sync-pass":passwords["sync"],"reader-pass":passwords["reader"]}


def initial_candidate(repo, ch, candidate, tenant, version, age_key):
    old=ch["previousRefs"]
    require(set(candidate)==set(old) and candidate[TENANT]!=old[TENANT]
            and all(candidate[k]==old[k] for k in old if k!=TENANT),
            "checkpoint_candidate_refs_invalid")
    head=candidate[TENANT]
    require(git(repo,"rev-list","--parents","-n","1",head).decode().split()==[head,old[TENANT]]
            and git(repo,"diff-tree","--no-commit-id","--name-only","-r","-z",
                    old[TENANT],head)==BLOB.encode()+b"\0"
            and not git(repo,"ls-tree","-r",candidate[MAIN]),
            "checkpoint_candidate_commit_invalid")
    prospective={"tenant":tenant,"generation":ch["generation"]+1,
                 "previousDigest":ch["anchorDigest"],"refsDigest":digest(candidate)}
    return initial_summary(read_bound_checkpoint(repo,prospective,candidate,tenant,version,age_key),version)


def initial_account(repo, anchor, snap, head, tenant, config_public, age_key, roles):
    from tenant_config import read_record, check_account_watermark
    record=read_record(repo,head,anchor,tenant,config_public,age_key)
    check_account_watermark(record,snap)
    require(record["account"]["emailVerifiedUnix"] is not None
            and record["recipients"]==sorted(v["ageRecipient"] for v in roles.values()),
            "checkpoint_account_not_verified")
    return record


def initial_source(repo,api,public,challenge,tenant,config_public,age_key,replica_key,
                   version,home,files,native,guard,*,clock=time.time):
    from tenant_config import update_context
    from replica_evidence import attest
    ch,anchor,snap,roles,check=update_context(api,public,challenge,tenant,clock,
                                             purpose="account_sync_checkpoint")
    old=snap["refs"]
    initial_account(repo,anchor,snap,old[TENANT],tenant,config_public,age_key,roles)
    require(not git(repo,"ls-tree","-r",old[MAIN]),"account_sync_requires_empty_main")
    require(native["checkpoint"]["engineVersion"]==version,"checkpoint_engine_version_mismatch")
    guard()
    payload,description=capture_archive(home,files,version,time.monotonic()+120)
    summary=initial_summary(payload,version)
    require(description==native["checkpoint"] and
            all(summary[k]==native[k] for k in ("deviceId","folderId","identitySha256")),
            "checkpoint_native_identity_changed")
    def stable():
        guard()
        check()
        verify_state(home,files,description,120)
        return True
    if refs(repo)==old:
        stage_payload(repo,anchor,old,tenant,version,
                      sorted(v["ageRecipient"] for v in roles.values()),payload,stable)
    candidate=refs(repo)
    require(initial_candidate(repo,ch,candidate,tenant,version,age_key)==summary,
            "checkpoint_retry_conflict")
    proof=attest(repo,challenge,public,replica_key,tenant,"sync",roles["sync"]["cloud"],
                 clock,120,config_public=config_public,age_key=age_key,checkpoint_version=version)
    require(proof["payload"]["syncCheckpoint"]==summary,"checkpoint_source_changed")
    stable()
    return proof


def initial_target(repo,api,public,challenge,tenant,config_public,age_key,replica_key,
                   version,source_proof,guard,*,clock=time.time):
    from tenant_config import update_context, fetch_candidate
    from recovery_witness import verify_scan_evidence
    from replica_evidence import attest
    ch,anchor,snap,roles,check=update_context(api,public,challenge,tenant,clock,
                                             purpose="account_sync_checkpoint")
    old=snap["refs"]
    candidate=verify_scan_evidence(ch,tenant,"sync",roles["sync"],source_proof,clock())
    account=initial_account(repo,anchor,snap,old[TENANT],tenant,config_public,age_key,roles)
    require(source_proof["payload"]["accountConfig"]["recordDigest"]==digest(account),
            "checkpoint_account_watermark_changed")
    before=refs(repo)
    require(before in (old,candidate),"checkpoint_target_diverged")
    scan(repo,before,120)
    guard()
    check()
    if before==old:
        fetch_candidate(repo,roles["sync"]["sourceUrl"],candidate[TENANT],120)
    require(initial_candidate(repo,ch,candidate,tenant,version,age_key)==source_proof["payload"]["syncCheckpoint"],
            "checkpoint_attestations_disagree")
    guard()
    check()
    if before==old:
        publish_existing_refs(repo,old,candidate)
    proof=attest(repo,challenge,public,replica_key,tenant,"history",roles["history"]["cloud"],
                 clock,120,config_public=config_public,age_key=age_key,checkpoint_version=version)
    require(all(proof["payload"][k]==source_proof["payload"][k]
                for k in ("refs","accountConfig","syncCheckpoint")), "checkpoint_attestations_disagree")
    guard()
    check()
    return proof


def stage_stopped(repo,api,public,tenant,version,recipients,home,files,guard,timeout=86400,
                  *, preserve_uncommitted=False):
    """Capture a guarded stopped source into an isolated current Git candidate.

    The guard is provided by the trusted host (or disposable test fixture).
    Both stop proofs and the exact current witness are mandatory. Never
    promote, push, acknowledge or modify the source.
    """
    repo,home,files=map(Path,(repo,home,files))
    paths=(repo,home,files)
    require(all(p.is_absolute() and p.resolve(strict=True)==p and p.is_dir() for p in paths)
            and all(a!=b and a not in b.parents and b not in a.parents
                    for i,a in enumerate(paths) for b in paths[i+1:]),
            "checkpoint_source_overlaps_candidate")
    require(git(repo,"rev-parse","--is-bare-repository").strip()==b"true",
            "checkpoint_candidate_must_be_bare")
    require(engine_version()==version,"checkpoint_engine_version_mismatch")
    binding=guard()
    anchor,snap=current(api,public,tenant)
    manifest=anchored_manifest(repo,snap)
    deadline=time.monotonic()+timeout
    main = (prepare_worktree_commit(repo,files,manifest)
            if preserve_uncommitted else manifest[MAIN])
    verify_worktree(repo,files,manifest[MAIN],deadline-time.monotonic(),
                    sync_marker=True,candidate_main=main)
    payload,expected=capture_archive(home,files,version,deadline)
    def check():
        require(guard()==binding,"checkpoint_source_binding_changed")
        require(current(api,public,tenant)==(anchor,snap),"checkpoint_state_changed")
        verify_state(home,files,expected,deadline-time.monotonic())
        verify_worktree(repo,files,manifest[MAIN],deadline-time.monotonic(),
                        sync_marker=True,candidate_main=main)
        require(guard()==binding and current(api,public,tenant)==(anchor,snap),
                "checkpoint_source_or_witness_changed")
        return True
    result=stage_payload(repo,anchor,manifest,tenant,version,recipients,payload,check,
                         main_candidate=main)
    require(guard()==binding and current(api,public,tenant)==(anchor,snap),
            "checkpoint_source_or_witness_changed")
    return {**result,"state":"checkpoint_candidate_staged","checkpoint":expected,
            "mainChanged":main!=manifest[MAIN],
            "acknowledged":False,"sourceDeletionAllowed":False}


def replicate_candidate(source,target,api,public,tenant,expected_digest,version,age_key,timeout=86400):
    """Replicate exactly one reviewed checkpoint commit into a stopped bare copy.

    Both paths must already be isolated by the trusted operator. This helper
    does not establish physical independence, mount ownership or a fence.
    Fetch objects without refs, then use one native all-ref CAS. Never
    overwrite a divergent target, remove a ref, or push to a live writer.
    """
    source,target=Path(source),Path(target)
    require(all(p.is_absolute() and p.resolve(strict=True)==p and p.is_dir()
                for p in (source,target))
            and not source.samefile(target) and source not in target.parents
            and target not in source.parents,"checkpoint_replica_path_invalid")
    require(all(git(p,"rev-parse","--is-bare-repository").strip()==b"true"
                for p in (source,target)),"checkpoint_replica_must_be_bare")
    anchor,snap=current(api,public,tenant)
    base=snap["refs"]
    candidate=refs(source)
    require(digest(candidate)==expected_digest,"checkpoint_candidate_review_changed")
    require(set(candidate)==set(base) and candidate[TENANT]!=base[TENANT]
            and all(candidate[k]==base[k] for k in base if k not in (MAIN,TENANT)),
            "checkpoint_candidate_refs_invalid")
    if candidate[MAIN]!=base[MAIN]:
        require(git(source,"rev-list","--parents","-n","1",candidate[MAIN]).decode().split()
                ==[candidate[MAIN],base[MAIN]],"checkpoint_candidate_main_invalid")
    head=candidate[TENANT]
    require(git(source,"rev-list","--parents","-n","1",head).decode().split()
            ==[head,base[TENANT]],"checkpoint_candidate_parent_invalid")
    require(git(source,"diff-tree","--no-commit-id","--name-only","-r","-z",
                base[TENANT],head)==BLOB.encode()+b"\0","checkpoint_candidate_tree_invalid")
    scan(source,candidate,timeout)
    prospective={"tenant":tenant,"generation":anchor["generation"]+1,
                 "previousDigest":digest(anchor),"refsDigest":digest(candidate)}
    # Decrypt/validate the exact prospective binding, not merely an age header.
    payload=read_at_anchor(source,prospective,candidate,tenant,version,age_key)
    from sync_checkpoint_state import describe_archive
    expected=describe_archive(payload,version)
    before=refs(target)
    require(before in (base,candidate),"checkpoint_replica_diverged")
    scan(target,before,timeout)
    def check():
        require(current(api,public,tenant)==(anchor,snap) and refs(source)==candidate,
                "checkpoint_replication_state_changed")
    check()
    if before==base:
        # Exact object transfer only; no refspec destination or FETCH_HEAD.
        changed={name:oid for name,oid in candidate.items() if oid!=base[name]}
        transfer_git(target,"-c","fetch.fsckObjects=true","fetch","--no-tags",
                     "--no-write-fetch-head","--",str(source),*sorted(set(changed.values())),
                     timeout=timeout)
        require(refs(target)==base,"checkpoint_replica_changed")
        require(all(git(target,"rev-parse",oid+"^{commit}").decode().strip()==oid
                    for oid in changed.values()),"checkpoint_replica_object_missing")
        check()
        publish_existing_refs(target,base,candidate)
    scan(target,candidate,timeout)
    require(read_at_anchor(target,prospective,candidate,tenant,version,age_key)==payload,
            "checkpoint_replica_payload_mismatch")
    check()
    require(refs(target)==candidate,"checkpoint_replica_changed")
    return {"state":"checkpoint_candidate_replicated","generation":prospective["generation"],
            "refsDigest":digest(candidate),"checkpoint":expected,"acknowledged":False,
            "nativeIndexVerified":False,
            "activationAllowed":False,"sourceDeletionAllowed":False}


def host_capture(args):
    # The same independently provisioned LVM inventory and namespace
    # barrier used by local_lvm_fence; no mount or activation action here.
    from local_lvm_fence import Lvm, configuration, current_freeze
    from lvm_mount_binding import verify_capture_mount
    from startup_mounts import fd_mount_id, local_tree, trusted_file
    from kube_client import Kube
    from witness_client import Client
    from sync_identity import validate_config, verify_device
    require(os.geteuid()==0,"trusted_host_root_required")
    for path in (args.source_inventory,args.ca,args.cert,args.key,args.public_key,
                 args.kube_ca,args.kube_token):
        trusted_file(path)
    for path in (args.key,args.kube_token):
        require(not Path(path).stat().st_mode&0o077,"insecure_host_credential")
    cfg=configuration(decode(read(args.source_inventory)))
    require(cfg["role"]=="sync" and cfg["machineId"]==Path("/etc/machine-id").read_text().strip()
            and len(cfg["identity"]["pvcUids"])==2 and args.data_pvc_uid in cfg["volumes"],
            "checkpoint_source_inventory_mismatch")
    root=Path(args.mount_root)
    require(root.is_absolute() and root.resolve(strict=True)==root and root!=Path("/"),
            "invalid_capture_mount_root")
    data=root/args.data_pvc_uid
    live_uid=next(uid for uid in cfg["volumes"] if uid!=args.data_pvc_uid)
    files=root/live_uid
    home=data/"syncthing"
    repo=Path(args.repository)
    require(repo.is_absolute() and repo.resolve(strict=True)==repo
            and all(repo!=p and repo not in p.parents and p not in repo.parents
                    for p in (data,files)), "checkpoint_source_overlaps_candidate")
    api=Client(args.endpoint,args.ca,args.cert,args.key)
    kube=Kube(args.kube_endpoint,args.kube_ca,args.kube_token)
    lvm=Lvm()
    with ExitStack() as stack:
        fds={}
        for uid,path in ((args.data_pvc_uid,data),(live_uid,files)):
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,fd)
            fds[uid]=(fd,path)
        def guard():
            ch=current_freeze(api,kube,args.public_key,cfg,time.time)
            raw=Path("/proc/self/mountinfo").read_text()
            observations={}
            for uid,(fd,path) in fds.items():
                m=verify_capture_mount(path,lvm.inspect(cfg,uid),raw)
                s=os.fstat(fd)
                current_stat=path.stat()
                require(fd_mount_id(fd)==m["mountId"]
                        and (s.st_dev,s.st_ino)==(current_stat.st_dev,current_stat.st_ino),
                        "checkpoint_source_binding_changed")
                observations[uid]=m
            require(len({m["device"] for m in observations.values()})==2
                    and repo.stat().st_dev not in {os.fstat(fd).st_dev for fd,_ in fds.values()},
                    "checkpoint_source_overlaps_candidate")
            local_tree(data,home,reason="checkpoint_unsafe_local_state")
            return {"freeze":digest(ch),"mounts":observations}
        guard()
        identity={"deviceId":args.device_id,"folderId":args.folder_id}
        for name in ("config.xml","cert.pem","key.pem"):
            s=(home/name).lstat()
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=4*1024*1024,
                    "invalid_checkpoint_identity")
        require(not (home/"key.pem").stat().st_mode&0o077,"insecure_checkpoint_identity_key")
        validate_config(read(home/"config.xml"),identity)
        verify_device(home,identity)
        return stage_stopped(repo,api,args.public_key,cfg["tenant"],args.engine_version,
                             args.recipient,home,files,guard,args.timeout,
                             preserve_uncommitted=args.preserve_uncommitted)


def replication_main(argv):
    from startup_mounts import trusted_file
    from witness_client import Client
    p=argparse.ArgumentParser(description="Replicate a checkpoint between isolated stopped bare copies (development)")
    for name in ("source","target","tenant","expected-refs-digest","engine-version","age-key",
                 "endpoint","ca","cert","key","public-key"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--timeout",type=int,default=86400)
    p.add_argument("--apply-development",action="store_true",required=True)
    a=p.parse_args(argv)
    try:
        require(os.geteuid()==0,"trusted_host_root_required")
        for path in (a.ca,a.cert,a.key,a.public_key,a.age_key):
            trusted_file(path)
        for path in (a.key,a.age_key):
            require(not Path(path).stat().st_mode&0o077,"insecure_host_credential")
        require(a.timeout>0,"invalid_checkpoint_timeout")
        api=Client(a.endpoint,a.ca,a.cert,a.key)
        print(json.dumps(replicate_candidate(a.source,a.target,api,a.public_key,a.tenant,
                         a.expected_refs_digest,a.engine_version,a.age_key,a.timeout),sort_keys=True))
    except (RecoveryError,IntegrityError,OSError,ValueError,TypeError,KeyError) as exc:
        print(json.dumps({"state":"blocked","reason":str(exc) if isinstance(exc,(RecoveryError,IntegrityError))
                          else type(exc).__name__,"activationAllowed":False,"sourceDeletionAllowed":False}))
        return 1
    return 0


def main():
    if sys.argv[1:2]==["replicate"]:
        return replication_main(sys.argv[2:])
    p=argparse.ArgumentParser(description="Stage a stopped native Sync checkpoint (development, no activation)")
    for name in ("source-inventory","mount-root","data-pvc-uid","repository","device-id","folder-id",
                 "engine-version","endpoint","ca","cert","key","public-key",
                 "kube-endpoint","kube-ca","kube-token"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--recipient",action="append",required=True)
    p.add_argument("--preserve-uncommitted",action="store_true",
                   help="Explicitly stage observed stopped ciphertext with the checkpoint")
    p.add_argument("--timeout",type=int,default=86400)
    args=p.parse_args()
    from kube_client import ApiError
    try:
        require(args.timeout>0,"invalid_checkpoint_timeout")
        print(json.dumps(host_capture(args),sort_keys=True))
    except (RecoveryError,IntegrityError,ApiError,OSError,ValueError,TypeError,KeyError,
            subprocess.SubprocessError,ET.ParseError) as exc:
        print(json.dumps({"state":"blocked","reason":str(exc) if isinstance(exc,(RecoveryError,IntegrityError))
                          else type(exc).__name__,"activationAllowed":False,"sourceDeletionAllowed":False}))
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
