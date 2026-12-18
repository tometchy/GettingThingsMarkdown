#!/usr/bin/env python3
"""One-shot initial account workload admission, with no scheduler release.

The trusted approver creates immutable templates only after verifying the
current signed witness reservation. A distinct creator can only create the
exact gated Pods. Neither credential can change a Pod or issue permits.
"""
import argparse
import json
import re
from pathlib import Path

from recovery_crypto import RecoveryError, decode, digest, read
from recovery_witness import ROLES, TENANT, identifier, require
from writer_fence import account_admission_plan, account_admission_reservation
from kube_client import Kube, ApiError
from witness_client import Client

MARKER="gtmd.io/account-bootstrap-alias"
TRUST_ROOT="/var/lib/gtmd/writer-trust"
GATE="gtmd.io/writer-admission"
CONFIG={
    "sync":{"gtmd-sync-runtime":("Opaque",{"api-key","sync-pass"}),
            "gtmd-sync-ca":("Opaque",{"tls.crt"})},
    "history":{"gtmd-history-runtime":("Opaque",{"admin-pass","sync-pass","reader-pass",
                                               "secret-key","internal-token","oauth-jwt"}),
               "gtmd-history-tls":("kubernetes.io/tls",{"tls.crt","tls.key"})},
}


def configuration(value):
    require(isinstance(value,dict) and set(value)=={"images","quotaBytes"}
            and isinstance(value["images"],dict) and set(value["images"])==set(ROLES)
            and all(isinstance(v,str) and re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}",v)
                    for v in value["images"].values())
            and type(value["quotaBytes"]) is int and 0<value["quotaBytes"]<=1024**5,
            "invalid_account_workload_settings")
    return value


def env(name,value):
    return {"name":name,"value":value}


def secret_env(name,secret,key):
    return {"name":name,"valueFrom":{"secretKeyRef":{"name":secret,"key":key,"optional":False}}}


def claim(name,claim_name):
    return {"name":name,"persistentVolumeClaim":{"claimName":claim_name}}


def secret_volume(name,secret):
    return {"name":name,"secret":{"secretName":secret,"defaultMode":420,"optional":False}}


def mount(name,path,readonly=False):
    return {"name":name,"mountPath":path,**({"readOnly":True} if readonly else {})}


def workload(tenant,role,settings,hostname,node_uid,pvc_uids):
    """Build the entire closed PodSpec, not a caller-supplied image/command."""
    require(isinstance(tenant,str) and TENANT.fullmatch(tenant) and role in ROLES
            and identifier(node_uid) and isinstance(hostname,str) and hostname
            and len(pvc_uids)==(2 if role=="sync" else 1)
            and len(set(pvc_uids))==len(pvc_uids) and all(identifier(v) for v in pvc_uids),
            "invalid_account_workload_identity")
    settings=configuration(settings)
    history_host="history."+tenant+".svc.cluster.local"
    common=[env("GTM_WRITER_FENCE_MODE","required"),env("GTM_RECOVERY_LAYOUT","git-only"),
            env("GTM_FENCE_TENANT",tenant),
            {"name":"GTM_FENCE_POD_UID","valueFrom":{"fieldRef":{"apiVersion":"v1","fieldPath":"metadata.uid"}}},
            env("GTM_FENCE_NODE_UID",node_uid),env("GTM_FENCE_PVC_UIDS",",".join(sorted(pvc_uids)))]
    volumes=[claim("data",role+"-data"),{"name":"startup-trust",
             "hostPath":{"path":TRUST_ROOT+"/"+tenant+"/"+role,"type":"Directory"}}]
    mounts=[mount("data","/data" if role=="sync" else "/var/lib/gitea"),
            mount("startup-trust","/run/gtmd-writer-fence",True)]
    if role=="sync":
        volumes += [claim("live","sync-live"),secret_volume("history-ca","gtmd-sync-ca")]
        mounts += [mount("live","/data/files"),mount("history-ca","/tls",True)]
        common += [secret_env("GTM_SYNCTHING_API_KEY","gtmd-sync-runtime","api-key"),
                   secret_env("GTM_GIT_PASSWORD","gtmd-sync-runtime","sync-pass"),
                   env("GTM_GIT_URL","https://"+history_host+":3000/archive/history.git"),
                   env("GTM_GIT_USERNAME","sync"),env("GTM_GIT_LFS_ENABLED","false"),
                   env("GTM_ISOLATED_LIVE_VOLUME","true"),
                   env("GTM_STORAGE_QUOTA_BYTES",str(settings["quotaBytes"]))]
        ports=[("api",8384),("mail",8385),("tcp",22000),("integrity",8390)]
    else:
        volumes += [{"name":"gitea-config","emptyDir":{}},secret_volume("history-tls","gtmd-history-tls")]
        mounts += [mount("gitea-config","/etc/gitea"),mount("history-tls","/tls",True)]
        common += [secret_env(k,"gtmd-history-runtime",v) for k,v in (
            ("GTM_GITEA_ADMIN_PASSWORD","admin-pass"),("GTM_GITEA_SYNC_PASSWORD","sync-pass"),
            ("GTM_GITEA_READER_PASSWORD","reader-pass"),("GITEA__security__SECRET_KEY","secret-key"),
            ("GITEA__security__INTERNAL_TOKEN","internal-token"),("GITEA__oauth2__JWT_SECRET","oauth-jwt"))]
        common += [env(k,v) for k,v in {
            "GTM_WORM_BACKUP_ENABLED":"false","GITEA__server__PROTOCOL":"https",
            "GITEA__server__DOMAIN":history_host,"GITEA__server__ROOT_URL":"https://"+history_host+":3000/",
            "GITEA__server__CERT_FILE":"/tls/tls.crt","GITEA__server__KEY_FILE":"/tls/tls.key",
            "GITEA__security__INSTALL_LOCK":"true","GITEA__service__DISABLE_REGISTRATION":"true",
            "GITEA__service__REQUIRE_SIGNIN_VIEW":"true","GITEA__server__DISABLE_SSH":"true",
            "GITEA__repository__FORCE_PRIVATE":"true","GITEA__database__DB_TYPE":"sqlite3",
            "GITEA__actions__ENABLED":"false","GITEA__repository__DISABLE_MIGRATIONS":"true",
            "GITEA__repository__DISABLE_GIT_HOOKS":"true"}.items()]
        ports=[("https",3000),("integrity",8390)]
    c={"name":role,"image":settings["images"][role],"imagePullPolicy":"IfNotPresent",
       "env":common,"volumeMounts":mounts,"ports":[{"name":n,"containerPort":p,"protocol":"TCP"} for n,p in ports],
       "resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"1","memory":"768Mi"}},
       "terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File",
       "securityContext":{"allowPrivilegeEscalation":False,"privileged":False,"capabilities":{"drop":["ALL"]}}}
    # Explicit native API defaults keep PodTemplate and Pod admission
    # identical. Any additional mutating admission defaults fail closed.
    spec={"containers":[c],"volumes":volumes,"restartPolicy":"Always","terminationGracePeriodSeconds":30,
          "dnsPolicy":"ClusterFirst","nodeSelector":{"kubernetes.io/hostname":hostname},
          "serviceAccountName":"default","serviceAccount":"default","automountServiceAccountToken":False,
          "schedulerName":"default-scheduler","priority":0,"preemptionPolicy":"PreemptLowerPriority",
          "enableServiceLinks":False,"schedulingGates":[{"name":GATE}],
          "securityContext":{"runAsUser":1000,"runAsGroup":1000,"runAsNonRoot":True,
                             "seccompProfile":{"type":"RuntimeDefault"}},
          "tolerations":[{"key":"node.kubernetes.io/"+k,"operator":"Exists","effect":"NoExecute",
                          "tolerationSeconds":300} for k in ("not-ready","unreachable")]}
    return {"apiVersion":"v1","kind":"Pod","metadata":{"name":role+"-0","namespace":tenant,
            "labels":{"gtm.io/tenant":tenant,"app":role}},"spec":spec}


def candidate(api,state,settings):
    """Read only exact current Kubernetes allocation and immutable inputs."""
    tenant=state["tenant"]
    alias=state["accountBootstrapAlias"]
    ns="/api/v1/namespaces/"+tenant
    namespace=api.get(ns)["metadata"]
    require(namespace.get("name")==tenant and not namespace.get("deletionTimestamp")
            and namespace.get("annotations",{}).get(MARKER)==alias
            and identifier(namespace.get("uid")),"account_namespace_binding_mismatch")
    plan={"namespaceUid":namespace["uid"],"roles":{}}
    pods={}
    for role in ROLES:
        a=state["accountEnrollment"]["allocations"][role]
        expected={role+"-data":a["pvcUid"]}
        if role=="sync":
            expected["sync-live"]=a["livePvcUid"]
        bindings={}
        hostnames=set()
        for name,uid in expected.items():
            pvc=api.get(ns+"/persistentvolumeclaims/"+name)
            cm,cs=pvc["metadata"],pvc["spec"]
            require(cm.get("uid")==uid and cm.get("namespace")==tenant and cm.get("name")==name
                    and not cm.get("deletionTimestamp") and pvc["status"]["phase"]=="Bound"
                    and cm.get("annotations",{}).get(MARKER)==alias
                    and cs.get("accessModes")==["ReadWriteOnce"] and cs.get("volumeMode","Filesystem")=="Filesystem",
                    "account_admission_plan_binding_mismatch")
            pv=api.get("/api/v1/persistentvolumes/"+cs["volumeName"])
            vm,vs=pv["metadata"],pv["spec"]
            annotations=vm.get("annotations",{})
            ref=vs.get("claimRef",{})
            require(vm.get("uid")==cm["annotations"].get("gtmd.io/target-pv-uid")
                    and not vm.get("deletionTimestamp") and pv["status"]["phase"]=="Bound"
                    and ref.get("uid")==uid and ref.get("namespace")==tenant and ref.get("name")==name
                    and vs.get("persistentVolumeReclaimPolicy")=="Retain" and "local" in vs
                    and annotations.get("gtmd.io/node-uid")==a["nodeUid"],
                    "account_admission_plan_binding_mismatch")
            node=api.get("/api/v1/nodes/"+annotations["gtmd.io/node"])["metadata"]
            hostname=node.get("labels",{}).get("kubernetes.io/hostname")
            require(node.get("uid")==a["nodeUid"] and not node.get("deletionTimestamp")
                    and isinstance(hostname,str) and hostname
                    and vs["nodeAffinity"]["required"]["nodeSelectorTerms"]==[{"matchExpressions":[
                        {"key":"kubernetes.io/hostname","operator":"In","values":[hostname]}]}],
                    "account_admission_plan_binding_mismatch")
            hostnames.add(hostname)
            bindings[name]={"pvcUid":uid,"pvUid":vm["uid"]}
        require(len(hostnames)==1,"account_admission_plan_binding_mismatch")
        config_uids={}
        for name,(kind,keys) in CONFIG[role].items():
            item=api.get(ns+"/secrets/"+name)
            m=item["metadata"]
            require(item.get("immutable") is True and item.get("type")==kind
                    and m.get("namespace")==tenant and m.get("name")==name
                    and not m.get("deletionTimestamp") and identifier(m.get("uid"))
                    and isinstance(item.get("data"),dict) and set(item["data"])==keys
                    and all(isinstance(v,str) and v for v in item["data"].values()),
                    "account_runtime_config_not_immutable")
            config_uids[name]=m["uid"]
        pod=workload(tenant,role,settings,hostnames.pop(),a["nodeUid"],list(expected.values()))
        plan["roles"][role]={"nodeUid":a["nodeUid"],"claims":bindings,"configUids":config_uids,
                             "workloadDigest":digest(pod)}
        pods[role]=pod
    return account_admission_plan(state,plan),pods


def gated_identities(api, tenant, plan):
    """Review the actual API-created pair against the signed workload digests.

    Only called with a plan from an authenticated witness reservation. No
    Secret data is needed by the independent host reader: those names/UIDs
    are pinned by the approver and their objects cannot be updated/deleted.
    """
    ns="/api/v1/namespaces/"+tenant
    namespace=api.get(ns)["metadata"]
    require(namespace.get("uid")==plan["namespaceUid"]
            and not namespace.get("deletionTimestamp")
            and "gtmd.io/freeze-digest" not in namespace.get("annotations",{}),
            "account_gated_namespace_mismatch")
    actual=list(api.list(ns+"/pods"))
    require(len(actual)==2 and {p["metadata"]["name"] for p in actual}=={r+"-0" for r in ROLES},
            "account_gated_pair_missing")
    identities={}
    for pod in actual:
        m,s=pod["metadata"],pod["spec"]
        role=m["name"][:-2]
        entry=plan["roles"][role]
        body={"apiVersion":"v1","kind":"Pod","metadata":{"name":m["name"],
              "namespace":tenant,"labels":m.get("labels")},"spec":s}
        require(m.get("namespace")==tenant and identifier(m.get("uid"))
                and not any(m.get(k) for k in ("deletionTimestamp","ownerReferences","finalizers","annotations"))
                and not s.get("nodeName") and s.get("schedulingGates")==[{"name":GATE}]
                and not pod.get("status",{}).get("containerStatuses")
                and digest(body)==entry["workloadDigest"],
                "account_gated_workload_mismatch")
        identities[role]={"podUid":m["uid"],"nodeUid":entry["nodeUid"],
                          "pvcUids":sorted(c["pvcUid"] for c in entry["claims"].values())}
    require(identities["sync"]["podUid"]!=identities["history"]["podUid"],
            "account_gated_identity_collision")
    return identities


def ensure(api,path,name,body,check):
    """No updates, deletes, substitutions or implicit repair."""
    try:
        actual=api.get(path+"/"+name)
    except ApiError as exc:
        if exc.code!=404:
            raise
        try:
            actual=api.request("POST",path,body)
        except ApiError as conflict:
            if conflict.code!=409:
                raise
            actual=api.get(path+"/"+name)
    require(check(actual),"account_admission_object_conflict")
    return actual


def admit(approver,creator,witness,public,tenant,settings):
    """Resume exact immutable template/Pod creation after the signed CAS."""
    state=witness.call({"action":"status","tenant":tenant})
    require(state.get("accountAdmission") is not None,"account_admission_reservation_missing")
    reservation=account_admission_reservation(state,public)
    plan,pods=candidate(approver,state,settings)
    require(reservation["plan"]==plan,"account_admission_reservation_conflict")
    def guard():
        require(witness.call({"action":"status","tenant":tenant})==state
                and candidate(approver,state,settings)==(plan,pods),"account_admission_state_changed")
    ns="/api/v1/namespaces/"+tenant
    for role in ROLES:
        guard()
        pod=pods[role]
        name="gtmd-"+role+"-approved"
        annotations={"gtmd.io/admission-reservation":digest(state["accountAdmission"]),
                     "gtmd.io/workload-digest":digest(pod)}
        body={"apiVersion":"v1","kind":"PodTemplate","metadata":{"name":name,"namespace":tenant,
              "annotations":annotations},"template":{"metadata":{"labels":pod["metadata"]["labels"]},
              "spec":pod["spec"]}}
        ensure(approver,ns+"/podtemplates",name,body,lambda a:
               a["metadata"].get("name")==name and a["metadata"].get("namespace")==tenant
               and a["metadata"].get("annotations")==annotations
               and identifier(a["metadata"].get("uid")) and not a["metadata"].get("deletionTimestamp")
               and a["template"].get("metadata",{}).get("labels")==pod["metadata"]["labels"]
               and a["template"]["spec"]==pod["spec"])
    identities={}
    for role in ROLES:
        guard()
        pod=pods[role]
        name=pod["metadata"]["name"]
        actual=ensure(creator,ns+"/pods",name,pod,lambda a:
               a["metadata"].get("name")==name and a["metadata"].get("namespace")==tenant
               and a["metadata"].get("labels")==pod["metadata"]["labels"]
               and identifier(a["metadata"].get("uid")) and not a["metadata"].get("deletionTimestamp")
               and a["spec"]==pod["spec"])
        identities[role]={"podUid":actual["metadata"]["uid"],"nodeUid":plan["roles"][role]["nodeUid"],
                          "pvcUids":sorted(c["pvcUid"] for c in plan["roles"][role]["claims"].values())}
    guard()
    return {"state":"account_workloads_gated","tenant":tenant,"identities":identities,
            "activationAllowed":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("tenant","settings","kube-endpoint","kube-ca","approver-token","creator-token",
                 "witness-endpoint","witness-ca","witness-cert","witness-key","witness-public"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--apply-development-admission",action="store_true")
    a=p.parse_args()
    try:
        from account_coordinator import trust_file
        for name in ("settings","kube_ca","approver_token","creator_token","witness_ca","witness_cert","witness_key","witness_public"):
            trust_file(getattr(a,name),private=name.endswith("_token") or name=="witness_key")
        require(Path(a.approver_token).resolve()!=Path(a.creator_token).resolve(),"account_admission_actors_not_independent")
        approver=Kube(a.kube_endpoint,a.kube_ca,a.approver_token)
        creator=Kube(a.kube_endpoint,a.kube_ca,a.creator_token)
        witness=Client(a.witness_endpoint,a.witness_ca,a.witness_cert,a.witness_key)
        settings=configuration(decode(read(a.settings)))
        if a.apply_development_admission:
            result=admit(approver,creator,witness,a.witness_public,a.tenant,settings)
        else:
            state=witness.call({"action":"status","tenant":a.tenant})
            result={"plan":candidate(approver,state,settings)[0],"activationAllowed":False}
        print(json.dumps(result,separators=(",",":")))
    except (RecoveryError,ApiError,OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        print(json.dumps({"state":"blocked","reason":str(exc) if isinstance(exc,RecoveryError) else type(exc).__name__,
                          "activationAllowed":False}))
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
