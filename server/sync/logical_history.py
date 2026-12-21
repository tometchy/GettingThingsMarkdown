"""Read-only exact logical Git accounting and candidate growth projection.

Ciphertext blob bytes, main plus protected roots, counted once. Neither
measurement nor projection reserves bytes or acknowledges a Syncthing write.
"""
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

OID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})")
PROTECTED = "refs/gtmd/protected/"
MAIN = "refs/heads/main"


class Meter:
    def __init__(self, git_dir, timeout, *, pinned=False):
        self.root = Path(git_dir).resolve(strict=True)
        self.pinned=pinned
        if pinned and Path(git_dir)!=Path("."):
            raise ValueError("Pinned history must use the current directory")
        self.deadline = time.monotonic()+timeout
        # No caller-controlled alternate/object directory, worktree or
        # replacement refs; no lazy fetch while reporting usage.
        self.env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_DIR=str(self.root),GIT_NO_REPLACE_OBJECTS="1",
                        GIT_NO_LAZY_FETCH="1",GIT_CONFIG_NOSYSTEM="1",
                        GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0",
                        GIT_OPTIONAL_LOCKS="0")
        if pinned:
            self.env.update(GIT_DIR=".",GIT_COMMON_DIR=".")
            # Same local-store requirement as the independently pinned
            # full integrity scanner: a symlink is not a native copy.
            for name in ("objects","objects/info","objects/pack"):
                path=self.root/name
                if path.is_symlink() or not path.is_dir():
                    raise ValueError("External or incomplete Git history")
        if any((self.root/name).exists() for name in (
                "objects/info/alternates","objects/info/http-alternates","info/grafts","shallow")):
            raise ValueError("External or incomplete Git history")
        if any((self.root/"objects/pack").glob("*.promisor")):
            raise ValueError("Partial Git history")
        if self.git("rev-parse","--is-shallow-repository",stdout=subprocess.PIPE).stdout.strip()!=b"false":
            raise ValueError("Shallow history is not supported")

    def git(self,*args,**kwargs):
        remaining=self.deadline-time.monotonic()
        if remaining<=0:
            raise TimeoutError("Logical history measurement timed out")
        command=["git",*(["--git-dir=.","--bare"] if self.pinned else []),
                 "-c","protocol.allow=never","-c","core.hooksPath=/dev/null","-c","core.fsmonitor=false",
                 "-c","gc.auto=0","-c","maintenance.auto=false",*args]
        return subprocess.run(command,env=self.env,check=True,
                              timeout=remaining,stderr=subprocess.DEVNULL,**kwargs)

    def roots(self):
        listing=self.git("for-each-ref","--format=%(refname) %(objectname) %(symref)",
                         MAIN,PROTECTED,stdout=subprocess.PIPE).stdout
        roots={}
        for line in listing.splitlines():
            parts=line.split()
            if len(parts)!=2:
                raise ValueError("Invalid or symbolic Git root")
            name,oid=parts
            name=name.decode("utf-8")
            if (name!=MAIN and not name.startswith(PROTECTED)) or name in roots or not OID.fullmatch(oid):
                raise ValueError("Invalid Git root")
            roots[name]=oid
        if MAIN not in roots or len({len(oid) for oid in roots.values()})!=1:
            raise ValueError("Missing main or mixed Git object format")
        if self.git("cat-file","-t",roots[MAIN].decode(),stdout=subprocess.PIPE).stdout.strip()!=b"commit":
            raise ValueError("Main is not a commit")
        return roots

    def count(self, roots):
        total=count=objects=0
        # Disk-backed metadata, not contents. Git rev-list deduplicates all
        # objects reachable from the union of the selected positive roots.
        with tempfile.TemporaryFile() as ids, tempfile.TemporaryFile() as info:
            self.git("rev-list","--objects","--no-object-names","--stdin",
                     input=b"\n".join(roots.values())+b"\n",stdout=ids)
            ids.seek(0)
            self.git("cat-file","--batch-check=%(objectname) %(objecttype) %(objectsize)",
                     stdin=ids,stdout=info)
            ids.seek(0)
            info.seek(0)
            for expected in ids:
                if time.monotonic()>=self.deadline:
                    raise TimeoutError("Logical history measurement timed out")
                row=info.readline().split()
                if len(row)!=3 or row[0]!=expected.strip() or not OID.fullmatch(row[0]):
                    raise ValueError("Missing or invalid Git object")
                size=int(row[2])
                if size<0 or row[1] not in (b"blob",b"tree",b"commit",b"tag"):
                    raise ValueError("Invalid Git object metadata")
                objects+=1
                if row[1]==b"blob":
                    total+=size
                    count+=1
            if info.read(1):
                raise ValueError("Unexpected Git object metadata")
        return dict(logicalHistoryBytes=total,blobCount=count,objectCount=objects,
                    mainRevision=roots[MAIN].decode(),
                    protectedRevisions=[oid.decode() for name,oid in roots.items() if name!=MAIN],
                    representation="git-ciphertext-blob-bytes")

    def unchanged(self,roots):
        if self.roots()!=roots:
            raise ValueError("Logical history roots changed")


def measure(git_dir,timeout=120):
    meter=Meter(git_dir,timeout)
    roots=meter.roots()
    result=meter.count(roots)
    meter.unchanged(roots)
    return result


def measure_anchored(expected,timeout=25):
    """Measure the exact authenticated main/protected roots, not live main.

    The caller authenticated the full manifest and supplied a private
    read-only bind of the original role repo as cwd. An unanchored local
    append may exist; report only the signed generation. No quota admission,
    deletion or unverified current usage is claimed.
    """
    if not isinstance(expected,dict) or not expected or len(expected)>10000:
        raise ValueError("Invalid history manifest")
    roots={}
    for name,oid in sorted(expected.items()):
        if not isinstance(name,str) or not isinstance(oid,str) or not OID.fullmatch(oid.encode("ascii")):
            raise ValueError("Invalid history manifest")
        if name==MAIN or name.startswith(PROTECTED):
            roots[name]=oid.encode("ascii")
    if MAIN not in roots or len({len(v) for v in roots.values()})!=1:
        raise ValueError("Invalid history manifest")
    meter=Meter(".",timeout,pinned=True)
    observed=meter.roots()
    if any(observed.get(name)!=oid for name,oid in roots.items() if name!=MAIN):
        raise ValueError("Protected root changed")
    meter.git("merge-base","--is-ancestor",roots[MAIN].decode(),observed[MAIN].decode())
    result=meter.count(roots)
    meter.unchanged(observed)
    return result


def project(git_dir,expected_main,candidate,limit,timeout=120):
    """Exact read-only projection for an already staged append-only commit.

    No trusted claim about an incoming file's size, no reservation, no
    ref mutation. A separate fenced transaction must revalidate and admit.
    """
    if (not isinstance(expected_main,str) or not isinstance(candidate,str)
            or not OID.fullmatch(expected_main.encode()) or not OID.fullmatch(candidate.encode())
            or len(candidate)!=len(expected_main) or type(limit) is not int or limit<0):
        raise ValueError("Invalid logical history projection")
    meter=Meter(git_dir,timeout)
    roots=meter.roots()
    if roots[MAIN].decode()!=expected_main:
        raise ValueError("Expected main is stale")
    if meter.git("cat-file","-t",candidate,stdout=subprocess.PIPE).stdout.strip()!=b"commit":
        raise ValueError("Candidate is not a commit")
    try:
        meter.git("merge-base","--is-ancestor",expected_main,candidate)
    except subprocess.CalledProcessError as exc:
        if exc.returncode==1:
            raise ValueError("Candidate rewrites history") from exc
        raise
    baseline=meter.count(roots)
    after=meter.count({**roots,MAIN:candidate.encode()})
    meter.unchanged(roots)
    growth=after["logicalHistoryBytes"]-baseline["logicalHistoryBytes"]
    if growth<0:
        raise ValueError("Append-only history cannot shrink")
    # Zero-growth operations remain possible after downgrade or gift expiry.
    # Deleting from the working tree never releases history quota.
    fits=growth==0 or after["logicalHistoryBytes"]<=limit
    return dict(currentBytes=baseline["logicalHistoryBytes"],
                projectedBytes=after["logicalHistoryBytes"],growthBytes=growth,
                limitBytes=limit,wouldFit=fits,admissionAllowed=False,
                expectedMain=expected_main,candidate=candidate,
                protectedRefs={name:oid.decode() for name,oid in roots.items() if name!=MAIN},
                representation="git-ciphertext-blob-bytes")


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("git_dir")
    parser.add_argument("--expected-main")
    parser.add_argument("--candidate")
    parser.add_argument("--limit-bytes",type=int)
    args=parser.parse_args()
    supplied=[args.expected_main is not None,args.candidate is not None,args.limit_bytes is not None]
    if any(supplied) and not all(supplied):
        parser.error("projection requires --expected-main, --candidate and --limit-bytes")
    print(json.dumps(project(args.git_dir,args.expected_main,args.candidate,args.limit_bytes)
                     if all(supplied) else measure(args.git_dir)))
