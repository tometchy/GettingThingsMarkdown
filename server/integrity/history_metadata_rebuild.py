"""Isolated reconstruction of technical Gitea metadata from verified full Git.

Development reference. Requires a new destination and loopback-only network
namespace. Never runs against existing Gitea state or changes a live route.
The source is read-only; only the fresh staged Git receives data.
"""
import base64
import errno
import getpass
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request

from git_integrity import IntegrityError, git, refs, scan
from recovery_witness import require, refmap
from recovery_crypto import MAX, RecoveryError, decode

MAIN="refs/heads/main"
BRANCHES={MAIN,"refs/heads/gtm-tenant","refs/heads/gtm-vault","refs/heads/gtm-mail"}
REPO=Path("git/repositories/archive/history.git")


def isolation():
    require({name for _,name in socket.if_nameindex()}=={"lo"},
            "history_rebuild_requires_network_none")


def run(args,env,*,data=None,timeout=90):
    return subprocess.run(args,input=data,env=env,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=timeout,check=True).stdout


def prepare(source,dest,manifest,passwords):
    isolation()
    source=Path(source).resolve(strict=True)
    dest=Path(dest)
    require(dest.is_absolute() and dest.parent.resolve(strict=True)==dest.parent
            and not dest.exists() and not dest.is_symlink()
            and source!=dest and dest not in source.parents and source not in dest.parents,
            "history_rebuild_requires_new_isolated_destination")
    require(set(passwords)=={"archive","reader","sync"} and
            len(set(passwords.values()))==3 and all(isinstance(p,str) and len(p)>=16
            and "\n" not in p and "\r" not in p for p in passwords.values()),
            "history_rebuild_requires_distinct_credentials")
    require(BRANCHES<=set(manifest) and refs(source)==manifest,"history_rebuild_manifest_mismatch")
    scan(source,manifest,120)
    dest.mkdir(mode=0o700)
    (dest/"data").mkdir(mode=0o700)
    (dest/"custom").mkdir(mode=0o700)
    (dest/"git"/"repositories").mkdir(parents=True,mode=0o700)
    cfg=dest/"app.ini"
    db=dest/"data"/"gitea.db"
    repo=dest/REPO
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    url="http://127.0.0.1:"+str(port)
    # Explicit installer secrets, generated via the native binary; the
    # manual INSTALL_LOCK path must not rely on the interactive installer.
    secret_env={k:v for k,v in os.environ.items() if not k.startswith(("GITEA_","GIT_"))}
    def generate(name):
        value=run(["gitea","generate","secret",name],secret_env).decode().strip()
        require(value and "\n" not in value and "\r" not in value,"invalid_generated_history_secret")
        return value
    internal=generate("INTERNAL_TOKEN")
    jwt=generate("JWT_SECRET")
    raw=f"""APP_NAME = GTMD isolated recovery
RUN_USER = {getpass.getuser()}
RUN_MODE = prod
[server]
PROTOCOL = http
HTTP_ADDR = 127.0.0.1
HTTP_PORT = {port}
DOMAIN = 127.0.0.1
ROOT_URL = {url}/
LOCAL_ROOT_URL = {url}/
DISABLE_SSH = true
OFFLINE_MODE = true
APP_DATA_PATH = {dest}/data
LFS_START_SERVER = false
[database]
DB_TYPE = sqlite3
PATH = {db}
[repository]
ROOT = {dest}/git/repositories
DEFAULT_BRANCH = main
[security]
INSTALL_LOCK = true
SECRET_KEY = {secrets.token_hex(32)}
INTERNAL_TOKEN = {internal}
[oauth2]
JWT_SECRET = {jwt}
[service]
DISABLE_REGISTRATION = true
REQUIRE_SIGNIN_VIEW = true
[actions]
ENABLED = false
[log]
MODE = console
LEVEL = Error
"""
    fd=os.open(cfg,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as stream:
        stream.write(raw)
    env={k:v for k,v in os.environ.items() if not k.startswith(("GITEA_","GIT_"))}
    # Gitea initializes its own global Git identity on web startup.
    # /dev/null is suitable for read-only Git helpers, not this writer.
    # Keep the mutable config private to the disposable stage.
    global_git=dest/".gitconfig"
    fd=os.open(global_git,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    os.close(fd)
    env.update(HOME=str(dest),GITEA_WORK_DIR=str(dest),GITEA_CUSTOM=str(dest/"custom"),
               GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=str(global_git),GIT_TERMINAL_PROMPT="0",
               NO_PROXY="127.0.0.1",no_proxy="127.0.0.1")
    base=["gitea","--work-path",str(dest),"--custom-path",str(dest/"custom"),"--config",str(cfg)]
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def api(user,path,method="GET",body=None):
        isolation()
        auth=base64.b64encode((user+":"+passwords[user]).encode()).decode()
        req=urllib.request.Request(url+"/api/v1/"+path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization":"Basic "+auth,"Content-Type":"application/json"},method=method)
        with opener.open(req,timeout=10) as response:
            raw=response.read(1024*1024)
            return json.loads(raw) if raw else None
    child=None
    def start():
        nonlocal child
        require(child is None,"duplicate_history_process")
        log_fd=os.open(dest/"history-rebuild.log",
                       os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
        with os.fdopen(log_fd,"ab") as log:
            child=subprocess.Popen(base+["web"],env=env,stdin=subprocess.DEVNULL,
                                   stdout=log,stderr=log)
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            require(child.poll() is None,"history_rebuild_process_exited")
            try:
                # /user requires valid credentials, unlike /version.
                if api("archive","user")["login"]=="archive":
                    return
            except (OSError,urllib.error.URLError):
                pass
            time.sleep(.5)
        raise RuntimeError("history_rebuild_api_timeout")
    def stop():
        nonlocal child
        isolation()
        require(child is not None and child.poll() is None,
                "history_rebuild_process_exited_before_shutdown")
        # Native authenticated management command on the isolated listener.
        # No additional capability, network or container exception.
        run(base+["manager","shutdown"],env,timeout=15)
        require(child.wait(timeout=30)==0,"history_rebuild_unclean_shutdown")
        child=None
    askpass=dest/"askpass"
    askpass.write_text('#!/bin/sh\ncase "$1" in *sername*) printf "%s\\n" "$GTMD_TEST_USER";; *) printf "%s\\n" "$GTMD_TEST_PASSWORD";; esac\n')
    askpass.chmod(0o700)
    def http_git(user,*args):
        auth_env={**env,"GIT_ASKPASS":str(askpass),"GTMD_TEST_USER":user,
                  "GTMD_TEST_PASSWORD":passwords[user],"NO_PROXY":"127.0.0.1","no_proxy":"127.0.0.1"}
        return run(["git","-c","http.followRedirects=false","-c","credential.helper=",*args],auth_env)
    remote=url+"/archive/history.git"
    def check_permissions():
        for user,push,admin in (("archive",True,True),("sync",True,False),("reader",False,False)):
            profile=api(user,"user")
            require(profile["login"]==user and bool(profile.get("is_admin",False))==admin,
                    "history_rebuild_user_mismatch")
            # Native receive-pack may return before Gitea's post-receive
            # metadata task marks the repository non-empty. Wait only for
            # that publication, never for a permission or privacy failure.
            deadline=time.monotonic()+15
            while True:
                registered=api(user,"repos/archive/history")
                perm=registered["permissions"]
                require(registered["private"] is True,
                        "history_rebuild_repo_not_private")
                require(perm["pull"] is True and perm["push"] is push
                        and perm["admin"] is admin,
                        "history_rebuild_permission_mismatch_"+user+
                        "_pull_"+str(perm["pull"])+"_push_"+str(perm["push"])+
                        "_admin_"+str(perm["admin"]))
                if registered["empty"] is False:
                    require(registered["default_branch"]=="main",
                            "history_rebuild_default_branch_mismatch")
                    break
                require(registered["empty"] is True and time.monotonic()<deadline,
                        "history_rebuild_repository_metadata_not_published")
                time.sleep(.25)
    try:
        run(base+["migrate"],env)
        for user,password in passwords.items():
            run(base+["admin","user","create","--username",user,
                      "--email",user+"@localhost.invalid","--password",password,
                      "--must-change-password=false"]+(["--admin"] if user=="archive" else []),env)
        start()
        api("archive","user/repos","POST",
            {"name":"history","private":True,"auto_init":False,"default_branch":"main"})
        for user,mode in (("sync","write"),("reader","read")):
            api("archive","repos/archive/history/collaborators/"+user,"PUT",{"permission":mode})
        # Use native receive-pack for main so Gitea updates repository
        # registration, empty/default-branch state and hooks normally.
        http_git("archive","--git-dir",str(source),"push",remote,MAIN+":"+MAIN)
        check_permissions()
        stop()
        require(repo.is_dir() and not repo.is_symlink(),"history_rebuild_repository_missing")
        # Preserve Gitea's native hooks/config; fetch every verified ref
        # offline, including protected namespaces not exposed by HTTP.
        require(set(refs(repo))<={MAIN} and refs(repo).get(MAIN)==manifest[MAIN],
                "history_rebuild_unexpected_initial_refs")
        git(repo,"-c","fetch.fsckObjects=true","fetch","--no-tags","--",
            str(source),"refs/*:refs/*",timeout=120)
        git(repo,"symbolic-ref","HEAD",MAIN)
        for setting in ("receive.denyNonFastForwards","receive.denyDeletes",
                        "receive.fsckObjects","transfer.fsckObjects"):
            git(repo,"config",setting,"true")
        scan(repo,manifest,120)
        start()
        check_permissions()
        visible=http_git("reader","ls-remote",remote,MAIN).decode().split()
        require(visible==[manifest[MAIN],MAIN],"history_rebuild_reader_cannot_read")
        # Deliberately attempt an actual write with the reader in this
        # isolated stage. Reject success; never remove a created ref to hide it.
        try:
            http_git("reader","--git-dir",str(source),"push",remote,
                     MAIN+":refs/heads/reader-must-not-write")
        except subprocess.CalledProcessError:
            pass
        else:
            raise RuntimeError("history_rebuild_reader_can_write")
        stop()
        scan(repo,manifest,120)
        require(refs(source)==manifest,"history_rebuild_source_changed")
        with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as conn:
            require(conn.execute("PRAGMA integrity_check").fetchall()==[("ok",)],
                    "history_rebuild_sqlite_corrupt")
        isolation()
        return {"state":"history_metadata_rebuilt_isolated","refs":len(manifest),
                "activationAllowed":False}
    except BaseException as original:
        # Cleanup must not mask the first failed operation. This path can
        # never return a prepared candidate, even after forced termination.
        if child is not None:
            try:
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=10)
            except (OSError,subprocess.SubprocessError):
                original.add_note("history_rebuild_failed_candidate_cleanup_failed")
        raise
    finally:
        askpass.unlink(missing_ok=True)



def prepare_from_config(source, dest, api, witness_public, tenant, config_public, age_key):
    """Isolated development orchestration with a current witness.

    Only recovered technical credentials are passed to native Gitea. A
    changed witness after reconstruction invalidates the candidate; the
    stage stays isolated for investigation, not published or deleted.
    """
    import tenant_config
    anchor, snap = tenant_config.current(api, witness_public, tenant)
    record = tenant_config.load(source, api, witness_public, tenant, config_public, age_key)
    require(tenant_config.current(api, witness_public, tenant) == (anchor, snap),
            "history_rebuild_config_state_changed")
    result = prepare(source, dest, snap["refs"], record["technical"]["historyPasswords"])
    require(tenant_config.current(api, witness_public, tenant) == (anchor, snap)
            and refs(source) == snap["refs"], "history_rebuild_config_state_changed")
    return {**result, "configVersion": record["version"], "generation": anchor["generation"]}

def account_candidate():
    """Fixed two-mount interface; no host keys, witness or network in this container."""
    try:
        request=decode(sys.stdin.buffer.read(MAX+1))
        require(isinstance(request,dict) and set(request)=={
            "manifest","passwords","sourceIdentity","stageIdentity"},
            "account_history_invalid_request")
        source,stage=Path("/source.git"),Path("/stage")
        for path,key in ((source,"sourceIdentity"),(stage,"stageIdentity")):
            s=path.stat()
            require([s.st_dev,s.st_ino]==request[key],"account_history_mount_changed")
        require(source.stat().st_dev==stage.stat().st_dev
                and os.statvfs(source).f_flag&os.ST_RDONLY
                and not os.statvfs(stage).f_flag&os.ST_RDONLY,
                "account_history_mount_mode_invalid")
        result=prepare(source,stage/"history",refmap(request["manifest"]),request["passwords"])
        print(json.dumps(result,separators=(",",":")))
        return 0
    except Exception as exc:
        # The source line and closed category identify the failing phase
        # without leaking native commands, credentials, paths or HTTP errors.
        line=1
        tb=exc.__traceback__
        while tb is not None:
            if tb.tb_frame.f_code.co_filename==__file__:
                line=tb.tb_lineno
            tb=tb.tb_next
        kind=("validation" if isinstance(exc,RecoveryError) else
              "git" if isinstance(exc,IntegrityError) else
              "timeout" if isinstance(exc,(subprocess.TimeoutExpired,TimeoutError)) else
              "process" if isinstance(exc,subprocess.CalledProcessError) else
              "io" if isinstance(exc,OSError) else "other")
        if kind=="io":
            # Never include the raw exception or path. Only fixed errno names.
            name=errno.errorcode.get(exc.errno,"")
            if name in {"EPERM","EACCES","ENOENT","EROFS","EIO","ENOSPC","EINVAL","ESRCH"}:
                kind+="_"+name.lower()
        print(json.dumps({"state":"blocked","reason":f"account_history_native_l{line}_{kind}",
                          "activationAllowed":False}))
        return 1


if __name__=="__main__":
    if sys.argv[1:]!=["--prepare-account-candidate"]:
        sys.exit(2)
    sys.exit(account_candidate())
