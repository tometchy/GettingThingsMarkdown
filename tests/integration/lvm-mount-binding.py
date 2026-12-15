"""Read-only local PV identity and mount binding tests."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/"server/integrity"), str(ROOT/"server/storage-controller")]
import lvm_mount_binding as m
from recovery_crypto import RecoveryError


def uid():
    return str(uuid.uuid4())


class API:
    def __init__(self, rows):
        self.rows = rows
    def get(self, path):
        return copy.deepcopy(self.rows[path])


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.pvc = uid()
        self.path = self.root/self.pvc
        self.path.mkdir()
        tenant = "gtm-"+"a"*32
        self.cfg = {"tenant": tenant, "role": "history", "namespaceUid": uid(), "machineId": "f"*32,
                    "identity": {"podUid": uid(), "nodeUid": uid(), "pvcUids": [self.pvc]},
                    "volumes": {self.pvc: {"vgName": "gtmd-ci", "vgUuid": "ABCDEF-1234-5678-9abc-def0-1234-ABCDEF",
                                           "lvUuid": "FEDCBA-4321-8765-cba9-0fed-4321-FEDCBA"}}}
        ns = "/api/v1/namespaces/"+tenant
        self.nspath = ns
        self.podpath = ns+"/pods/history-0"
        self.claimpath = ns+"/persistentvolumeclaims/history-data"
        self.pvpath = "/api/v1/persistentvolumes/pv-ci"
        self.rows = {
            ns: {"metadata": {"name": tenant, "uid": self.cfg["namespaceUid"], "resourceVersion": "1"},
                 "status": {"phase": "Active"}},
            "/api/v1/nodes/node": {"metadata": {"name": "node", "uid": self.cfg["identity"]["nodeUid"],
                                               "labels": {"kubernetes.io/hostname": "host"}}},
            self.podpath: {"metadata": {"name": "history-0", "uid": self.cfg["identity"]["podUid"],
                                        "namespace": tenant},
                           "spec": {"nodeName": "node", "volumes": [{"persistentVolumeClaim": {"claimName": "history-data"}}]}},
            self.claimpath: {"metadata": {"name": "history-data", "uid": self.pvc, "namespace": tenant},
                             "status": {"phase": "Bound"}, "spec": {"volumeName": "pv-ci",
                                 "accessModes": ["ReadWriteOnce"], "storageClassName": "local"}},
            self.pvpath: {"metadata": {"name": "pv-ci", "uid": uid()}, "status": {"phase": "Bound"},
                          "spec": {"claimRef": {"uid": self.pvc, "name": "history-data", "namespace": tenant},
                                   "persistentVolumeReclaimPolicy": "Retain", "accessModes": ["ReadWriteOnce"],
                                   "storageClassName": "local", "local": {"path": str(self.path)},
                                   "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                                       {"key": "kubernetes.io/hostname", "operator": "In", "values": ["host"]}]}]}}}}}
        d = self.path.stat().st_dev
        self.device = str(os.major(d))+":"+str(os.minor(d))
        self.state = {"active": True, "readOnly": False, "activationSkip": False, "device": self.device}
        self.mount = "1 2 "+self.device+" / "+str(self.path)+" rw - ext4 /dev/dm-0 rw\n"

    def bound(self):
        return m.bound_mounts(API(self.rows), self.cfg, "node", self.root)

    def test_exact_api_binding(self):
        self.assertEqual(self.bound(), {self.pvc: self.path})
        self.rows[self.pvpath]["spec"]["local"]["path"] = str(self.root)
        with self.assertRaises(RecoveryError):
            self.bound()

    def account_slot(self):
        slot = self.root/"slot-01"
        slot.mkdir()
        pv_uid = self.rows[self.pvpath]["metadata"]["uid"]
        self.cfg["volumes"][self.pvc].update(pvUid=pv_uid, mount=str(slot))
        self.rows[self.pvpath]["spec"]["local"]["path"] = str(slot)
        self.rows[self.nspath]["metadata"]["annotations"] = {"gtmd.io/account-bootstrap-alias":"alias"}
        self.rows[self.claimpath]["metadata"]["annotations"] = {
            "gtmd.io/account-bootstrap-alias":"alias","gtmd.io/target-pv-uid":pv_uid}
        return slot

    def test_account_pinned_slot(self):
        slot = self.account_slot()
        self.assertEqual(self.bound(), {self.pvc:slot})
        del self.rows[self.nspath]["metadata"]["annotations"]
        self.assertEqual(self.bound(), {self.pvc:slot})

    def test_account_never_falls_back_to_pvc_path(self):
        self.account_slot()
        entry = self.cfg["volumes"][self.pvc]
        del entry["pvUid"]
        del entry["mount"]
        self.rows[self.pvpath]["spec"]["local"]["path"] = str(self.path)
        with self.assertRaisesRegex(RecoveryError,"account_requires_pinned_pv_slots"):
            self.bound()

    def test_pinned_slot_rejects_substitution(self):
        slot = self.account_slot()
        entry = self.cfg["volumes"][self.pvc]
        original = dict(entry)
        for key,value in (("pvUid",uid()),("mount",str(self.root)),("mount",str(self.root.parent))):
            entry[key] = value
            with self.assertRaises(RecoveryError):
                self.bound()
            entry.update(original)
        link = self.root/"link"
        link.symlink_to(slot, target_is_directory=True)
        entry["mount"] = str(link)
        self.rows[self.pvpath]["spec"]["local"]["path"] = str(link)
        with self.assertRaisesRegex(RecoveryError,"pinned_pv_slot_mismatch"):
            self.bound()
        entry.update(original)
        self.rows[self.pvpath]["spec"]["local"]["path"] = str(slot)
        self.rows[self.claimpath]["metadata"]["annotations"]["gtmd.io/target-pv-uid"] = uid()
        with self.assertRaisesRegex(RecoveryError,"account_claim_slot_mismatch"):
            self.bound()
        del entry["mount"]
        with self.assertRaisesRegex(RecoveryError,"invalid_lvm_volume"):
            self.bound()

    def test_reject_mismatches(self):
        cases = [(self.pvpath, "spec", "persistentVolumeReclaimPolicy", "Delete"),
                 (self.pvpath, "spec", "nodeAffinity", {}),
                 (self.claimpath, "metadata", "uid", uid()),
                 (self.podpath, "spec", "nodeName", "other"),
                 (self.podpath, "spec", "hostPID", True),
                 (self.podpath, "spec", "containers", [{"securityContext": {"privileged": True}}]),
                 (self.nspath, "metadata", "annotations", {m.MARKER: "a"*64})]
        for path, section, key, value in cases:
            old = copy.deepcopy(self.rows)
            self.rows[path][section][key] = value
            with self.assertRaises(RecoveryError):
                self.bound()
            self.rows = old

    def test_exact_mount_not_fallback_or_stack(self):
        self.assertEqual(m.verify_mount(self.path, self.state, self.mount),
                         {"device":self.device,"filesystem":"ext4","mountId":1})
        with self.assertRaisesRegex(RecoveryError,"unexpected_nested_startup_mount"):
            m.verify_mount(self.path,self.state,self.mount+
                           "3 1 "+self.device+" /sub "+str(self.path/"hidden")+" rw - ext4 /dev/dm-0 rw\n")
        for raw in ("", self.mount*2, self.mount.replace(" / ", " /subdir "),
                    self.mount.replace(" rw ", " ro "), self.mount.replace("ext4", "tmpfs"),
                    self.mount.replace(self.device, "999:1")):
            with self.assertRaises(RecoveryError):
                m.verify_mount(self.path, self.state, raw)
        with self.assertRaises(RecoveryError):
            m.verify_mount(self.path, {**self.state, "readOnly": True}, self.mount)


if __name__ == "__main__":
    unittest.main()
