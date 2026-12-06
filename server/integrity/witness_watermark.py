"""External digest watermark for an etcd-backed witness.

A single trusted witness authority uses an independently durable directory
outside the etcd snapshot/restore domain. No additional service, customer
data, or full state copy. All transitions (including permits) are covered.
"""
import base64
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile

from recovery_crypto import RecoveryError, canonical, decode

from witness_etcd import COORDINATION_KEY
MAX_STATE = 512 * 1024
MAX_RECORD = 2 * MAX_STATE
HASH = re.compile(r"[0-9a-f]{64}\Z")


def require(ok, reason):
    if not ok:
        raise RecoveryError(reason)


def fingerprint(raw):
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


class WatermarkedStore:
    """Serializes one tenant across processes sharing this exact directory.

    Durable intent before etcd CAS; durable completion before any response.
    A crash with uncertain outcome is not permission to accept old state.
    """
    def __init__(self, store, directory):
        self.store = store
        self.root = Path(directory)
        s = self.root.lstat()
        require(self.root.is_absolute() and self.root.resolve(strict=True) == self.root
                and stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid()
                and not s.st_mode & 0o077, "insecure_watermark_directory")

    @contextlib.contextmanager
    def locked(self, tenant):
        require(isinstance(tenant, str) and COORDINATION_KEY.fullmatch(tenant), "invalid_watermark_tenant")
        fd = os.open(self.root/(tenant+".lock"),
                     os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
        try:
            s = os.fstat(fd)
            require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                    and s.st_nlink == 1 and not s.st_mode & 0o077, "insecure_watermark_lock")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield self.root/(tenant+".json")
        finally:
            os.close(fd)

    def load(self, path, tenant):
        try:
            fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as f:
            s = os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                    and s.st_nlink == 1 and not s.st_mode & 0o077 and s.st_size <= MAX_RECORD,
                    "insecure_watermark_record")
            raw = f.read(MAX_RECORD+1)
        record = decode(raw)
        require(isinstance(record, dict) and type(record.get("schema")) is int
                and ((record["schema"]==1 and set(record)=={"schema","tenant","committed","pending"})
                     or (record["schema"]==2 and set(record)=={"schema","tenant","committed","pending","successor"}))
                and record["tenant"] == tenant
                and all(v is None or isinstance(v,str) and HASH.fullmatch(v)
                        for v in (record["committed"],record["pending"]))
                and (record["pending"] is not None or record["committed"] is not None)
                and record["pending"] != record["committed"], "invalid_watermark_record")
        if record["schema"]==2:
            if record["pending"] is None:
                require(record["successor"] is None,"unexpected_watermark_successor")
            else:
                require(isinstance(record["successor"],str),"invalid_watermark_successor")
                try:
                    successor=base64.b64decode(record["successor"],validate=True)
                except ValueError as exc:
                    raise RecoveryError("invalid_watermark_successor") from exc
                require(0<len(successor)<=MAX_STATE and fingerprint(successor)==record["pending"],
                        "watermark_successor_digest_mismatch")
        return record

    def save(self, path, tenant, committed, pending=None, successor=None):
        require((pending is None and successor is None) or
                (isinstance(successor,bytes) and 0<len(successor)<=MAX_STATE
                 and fingerprint(successor)==pending),"invalid_watermark_successor")
        record = {"schema":2,"tenant":tenant,"committed":committed,"pending":pending,
                  "successor":base64.b64encode(successor).decode("ascii") if successor is not None else None}
        with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as f:
            tmp = Path(f.name)
            try:
                f.write(canonical(record))
                f.flush()
                os.fsync(f.fileno())
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
        try:
            os.replace(tmp,path)
            fd = os.open(self.root, os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)

    def checked(self, path, tenant):
        record = self.load(path,tenant)
        raw, revision = self.store.read(tenant)
        actual = fingerprint(raw)
        if record is None:
            require(raw is None and revision == 0,"watermark_missing_for_existing_state")
        elif record["pending"] is not None:
            # The exact prepared signed value is durable before any CAS.
            # If the predecessor remains (or was restored), safely finish
            # precisely that transition. Never return the predecessor,
            # invent a replacement, extend a lease or reset the intent.
            if actual != record["pending"]:
                require(record["schema"]==2 and actual==record["committed"],
                        "watermark_transition_uncertain_or_rollback")
                successor=base64.b64decode(record["successor"],validate=True)
                require(self.store.cas(tenant,revision,successor),"watermark_resume_cas_conflict")
                raw,revision=self.store.read(tenant)
                actual=fingerprint(raw)
                require(actual==record["pending"],"watermark_successor_not_confirmed")
            self.save(path,tenant,actual)
        else:
            require(actual == record["committed"],"witness_state_rollback_or_substitution")
        return raw, revision

    def read(self, tenant):
        with self.locked(tenant) as path:
            return self.checked(path,tenant)

    def cas(self, tenant, revision, raw):
        require(isinstance(raw,bytes) and 0<len(raw)<=MAX_STATE,"invalid_watermark_state")
        with self.locked(tenant) as path:
            previous, current_revision = self.checked(path,tenant)
            if current_revision != revision:
                return False
            before, after = fingerprint(previous), fingerprint(raw)
            require(before != after,"watermark_successor_unchanged")
            self.save(path,tenant,before,after,raw)
            # On ANY failure or lost response keep the prepared successor.
            # Later reads can complete only this exact prepared value.
            require(self.store.cas(tenant,revision,raw),"watermark_cas_outcome_blocked")
            confirmed, _ = self.store.read(tenant)
            require(fingerprint(confirmed) == after,"watermark_successor_not_confirmed")
            self.save(path,tenant,after)
            return True
