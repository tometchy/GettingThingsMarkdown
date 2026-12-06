"""Synthetic independent current-witness and key fixture, real Git/age."""
from pathlib import Path
import subprocess
from recovery_crypto import digest, sign
from git_integrity import refs, git
import tenant_config as config


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL)


class Fixture:
    tenant = "gtm-" + "a" * 32

    def __init__(self, root, repo):
        self.repo = repo
        self.root = Path(root)
        for name in ("witness", "config"):
            key = self.root / (name + ".key")
            pub = self.root / (name + ".pub")
            run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key))
            run("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub))
            setattr(self, name + "_key", key)
            setattr(self, name + "_pub", pub)
        self.age = [self.root / ("age-" + str(i)) for i in range(3)]
        for key in self.age:
            run("age-keygen", "-o", str(key))
        self.recipients = [run("age-keygen", "-y", str(key)).decode().strip() for key in self.age[:2]]
        self.state = {}
        self.anchor(refs(repo))

    def call(self, request):
        assert request == {"action": "status", "tenant": self.tenant}
        return self.state

    def anchor(self, manifest, *, account=False):
        generation = self.state.get("generation", 0) + 1
        a = {"schema": 1, "kind": "generation", "tenant": self.tenant,
             "generation": generation, "previousDigest": self.state.get("anchorDigest"),
             "refsDigest": digest(manifest), "committedUnix": 123456 + generation}
        self.state = {"generation": generation, "refs": manifest,
                      "anchor": sign(a, self.witness_key), "anchorDigest": digest(a),
                      "trustDigest": "f" * 64, "retentionDigest": "d" * 64, "repair": None, "challenge": None,
                      "writerFence": {"phase": "frozen", "epoch": 1,
                                      "freeze": {"plan": None, "proofs": {"sync": {}, "history": {}}}}}
        if account:
            record = config.read_record(self.repo, manifest[config.TENANT], a, self.tenant,
                                        self.config_pub, self.age[0])
            self.state["accountWatermark"] = sign({"schema": 1, "kind": "account_config_watermark",
                "tenant": self.tenant, "version": record["version"], "recordDigest": digest(record)},
                self.witness_key)

    def stage(self, version, passwords):
        return config.stage(self.repo, self, self.witness_pub, self.tenant,
                            self.config_pub, self.config_key, self.age[0], self.recipients,
                            version, {"historyPasswords": passwords})

    def load(self, repo=None, key=None, public=None):
        return config.load(repo or self.repo, self, self.witness_pub, self.tenant,
                           public or self.config_pub, key or self.age[0])

    def replicate(self, destination):
        from git_integrity import stage_rebuild
        stage_rebuild(str(self.repo), destination, refs(self.repo), 120)
