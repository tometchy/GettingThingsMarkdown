import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/integrity"))
import sync_index_probe as probe
from recovery_crypto import RecoveryError


class Tests(unittest.TestCase):
    def test_exact_receive_only_flag_is_observation_not_activation(self):
        entry={"name":"opaque","type":"FILE_INFO_TYPE_FILE","deleted":False,
               "ignored":False,"mustRescan":False,"localFlags":0,"invalid":False}
        self.assertEqual(probe.classify(entry,"opaque"),"valid")
        self.assertEqual(probe.classify({**entry,"localFlags":8,"invalid":True},"opaque"),
                         "receive_only_pending")
        for change in ({"localFlags":8,"invalid":False},{"localFlags":12,"invalid":True},
                       {"localFlags":64,"invalid":True},{"invalid":True},
                       {"ignored":True},{"deleted":True},{"mustRescan":True},
                       {"name":"wrong"}):
            with self.assertRaises(RecoveryError):
                probe.classify({**entry,**change},"opaque")
        with self.assertRaises(RecoveryError):
            probe.classify(None,"opaque")

    def test_only_loopback(self):
        with patch.object(probe.socket,"if_nameindex",return_value=[(1,"lo")]):
            probe.isolated()
        with patch.object(probe.socket,"if_nameindex",return_value=[(1,"lo"),(2,"eth0")]):
            with self.assertRaisesRegex(RecoveryError,"requires_network_none"):
                probe.isolated()

    def test_writable_source_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(RecoveryError,"requires_read_only_mount"):
                probe.readonly(Path(d))

    def test_only_regular_tree_and_empty_technical_marker(self):
        with tempfile.TemporaryDirectory() as d,patch.object(probe,"readonly"):
            root=Path(d)
            with self.assertRaisesRegex(RecoveryError,"requires_empty_marker"):
                probe.tree(root)
            (root/".stfolder").mkdir()
            (root/"cipher").write_bytes(b"opaque")
            self.assertEqual(probe.tree(root),["cipher"])
            (root/"link").symlink_to(root/"cipher")
            with self.assertRaisesRegex(RecoveryError,"unsafe_index_tree_file"):
                probe.tree(root)
            (root/"link").unlink()
            (root/".stfolder"/"unexpected").write_bytes(b"opaque")
            with self.assertRaisesRegex(RecoveryError,"requires_empty_marker"):
                probe.tree(root)


if __name__=="__main__":
    unittest.main()
