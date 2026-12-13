"""Route documents by domain without coupling page storage to the transactional resource table."""
from .store import ObjectStore


class PageDocuments:
    def __init__(self, base, ctx, namespace, prefix):
        self.base = base
        self.ctx, self.namespace, self.prefix = ctx, namespace, prefix
        self.routes = [(path,ObjectStore(ctx,namespace,prefix+"-"+bucket)) for path,bucket in
                       (("portal-alerts/","alerts"),("audit-detections/","alerts"),("privileged-access/policy-alerts","alerts"),
                        ("risk-reviews/","reviews"),("risk-events/","access-events"),("overview/","overview"))]

    def select(self, name):
        return next((store for path,store in self.routes if name.startswith(path)),self.base)

    def __getattr__(self, method):
        if method == "in_region":
            scope = getattr(self.base, method)
            return lambda region, prefixes: PageDocuments(scope(region, prefixes), self.ctx, self.namespace, self.prefix)
        if method in {"get","get_json","get_with_etag","put","put_json","put_new","put_if_match","list","uri"}:
            def routed(name,*args,**kwargs):
                return getattr(self.select(name),method)(name,*args,**kwargs)
            return routed
        return getattr(self.base,method)

    def iter_json_objects(self, prefix):
        store = self.select(prefix)
        if hasattr(store,"iter_json_objects"):
            yield from store.iter_json_objects(prefix)
        else:
            for key in store.list(prefix):
                yield key,store.get_json(key)

    def with_write_audit(self, callback):
        return PageDocuments(self.base.with_write_audit(callback),self.ctx,self.namespace,self.prefix)
