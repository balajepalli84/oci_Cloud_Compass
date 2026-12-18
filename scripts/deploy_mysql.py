"""Stage immutable role archives, switch guarded versions or restore checkpointed sources."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import base64, hashlib, json, os, sys, time
import oci

c, action, *targets = sys.argv[1:]
base=Path("reports/mysql-checkpoint")
cfg=oci.config.from_file(profile_name="compass")
signer=oci.auth.signers.SecurityTokenSigner(Path(cfg["security_token_file"]).expanduser().read_text().strip(),
    oci.signer.load_private_key_from_file(os.path.expanduser(cfg["key_file"])))
f=oci.functions.FunctionsManagementClient(cfg,signer=signer)
m=oci.functions.models
app=next(x for x in f.list_applications(c).data if x.display_name=="compass-v2-app")
roles={x.display_name:x.id for x in f.list_functions(app.id).data}
ids=json.loads(Path("reports/mysql-secrets-ids.json").read_text())
def perform(role):
    assert role in ids
    checkpoint=json.loads((base/(role+".json")).read_text())
    old=checkpoint["source"]
    assert old["source_code_sha256"]==checkpoint["sha256"]
    source=old["archive_source_details"]
    archive=base/"candidate"/(role+".zip")
    digest=hashlib.sha256(archive.read_bytes()).hexdigest()
    staged=archive.with_suffix(".json")
    obj=f"compass-{role}-mysql-{digest[:20]}.zip"
    if action=="stage":
        client=oci.object_storage.ObjectStorageClient(cfg,signer=signer,timeout=(300,300))
        bucket=(source["namespace"],source["bucket_name"],obj)
        raw=archive.read_bytes()
        md5=base64.b64encode(hashlib.md5(raw).digest()).decode()
        try:
            result=client.put_object(*bucket,raw,content_md5=md5,if_none_match="*")
        except oci.exceptions.ServiceError as e:
            if e.status!=412:raise
        head=client.head_object(*bucket).headers
        assert head["content-md5"]==md5
        staged.write_text(json.dumps(dict(source,object_name=obj,object_version_id=head["version-id"])))
        print(role,"staged",digest[:20],flush=True)
        return
    new=json.loads(staged.read_text())
    assert new["object_name"]==obj
    res=f.get_function(roles[role])
    live=res.data
    config=live.config.copy()
    for k in ("COMPASS_DB_SECRET","COMPASS_DB_SOURCE","COMPASS_DATABASE"):
        config.pop(k,None)
    assert hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()==checkpoint["config_digest"]
    assert live.source_details.source_code_sha256 in (digest,checkpoint["sha256"])
    if action=="check":
        print(role,live.lifecycle_state,live.config.get("COMPASS_DATABASE","nosql"),live.source_details.source_code_sha256[:20])
        return
    assert action in ("restore","nosql","mysql")
    if action!="restore":
        config.update(COMPASS_DB_SECRET=ids[role],COMPASS_DB_SOURCE="compass-iad",COMPASS_DATABASE=action)
    target=source if action=="restore" else new
    expected=checkpoint["sha256"] if action=="restore" else digest
    if live.source_details.source_code_sha256==expected and config==live.config and live.lifecycle_state=="ACTIVE":
        return
    details=m.UpdateArchiveFunctionSourceDetails(handler=old["handler"],
        archive_source_details=m.UpdateObjectStorageArchiveSourceDetails(**target))
    if live.source_details.source_code_sha256==expected:
        details=None
    f.update_function(live.id,m.UpdateFunctionDetails(source_details=details,config=config),if_match=res.headers["etag"])
    for _ in range(80):
        time.sleep(4)
        x=f.get_function(live.id).data
        if x.lifecycle_state=="ACTIVE" and x.source_details.source_code_sha256==expected and x.config==config:
            print(role,"ACTIVE",action,expected[:20],flush=True)
            return
        if x.lifecycle_state=="FAILED":break
    raise RuntimeError(role+" deployment not confirmed")
with ThreadPoolExecutor(7 if action=="mysql" else 3) as pool:
    list(pool.map(perform,targets or ids))
