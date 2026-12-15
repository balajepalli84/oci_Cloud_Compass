"""Enroll or retire one Compass publisher in the master's registry."""
import argparse
from datetime import date
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "function"))


def main():
    from guard.context import OciContext
    from guard.fleet_master import FleetStore
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="DEFAULT")
    parser.add_argument("--compartment", required=True, help="Master Compass data compartment OCID")
    parser.add_argument("--region", required=True, help="Master Compass home region")
    parser.add_argument("--publisher", required=True, help="OAuth client ID, or local for the master itself")
    parser.add_argument("--tenancy", required=True, help="Source tenancy OCID")
    parser.add_argument("--name", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--portal", required=True, help="Approved source URL ending in /admin/")
    parser.add_argument("--start", required=True, type=date.fromisoformat)
    parser.add_argument("--retire", type=date.fromisoformat, help="Exclusive last cycle, immediately disables new uploads")
    parser.add_argument("--grace-hours", type=int, default=6, choices=range(25), metavar="0-24")
    args = parser.parse_args()
    portal = urlsplit(args.portal)
    if (portal.scheme != "https" or not portal.hostname or portal.username or portal.password or
            portal.query or portal.fragment or portal.path.rstrip("/") != "/admin"):
        parser.error("--portal must be an HTTPS source Compass /admin/ URL")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,48}",args.publisher):
        parser.error("--publisher must be a client ID up to 48 ASCII characters, or local")
    if not re.fullmatch(r"ocid1\.tenancy\.[a-z0-9.-]{1,180}",args.tenancy):
        parser.error("Invalid source tenancy OCID")
    if args.retire and args.retire < args.start:
        parser.error("Retirement precedes enrollment")
    os.environ.update(FLEET_PREFIX="compass_fleet",DATA_COMPARTMENT=args.compartment)
    ctx = OciContext.from_config_file(args.profile,args.region)
    if args.publisher=="local" and args.tenancy!=ctx.tenancy_id:
        parser.error("The local publisher must be the master tenancy")
    db = FleetStore(ctx)
    old, tag = db.get("registry",publisher=args.publisher)
    if old and old["source"]!=args.tenancy:
        parser.error("This publisher is already bound to another tenancy")
    if old and old["info"]["start"]!=args.start.isoformat():
        parser.error("Keep the original start date when updating an enrollment")
    if any(r["source"]==args.tenancy and r["publisher"]!=args.publisher for r in db.rows("registry")):
        parser.error("This tenancy is already enrolled with a different publisher")
    info = {"name":args.name,"owner":args.owner,"environment":args.environment,"portal":args.portal,
            "start":args.start.isoformat(),"end":args.retire.isoformat() if args.retire else "",
            "enabled":not args.retire,"grace_hours":args.grace_hours}
    row = {"publisher":args.publisher,"source":args.tenancy,"info":info}
    if old!=row and not db.save("registry",row,tag):
        raise SystemExit("Registry changed during enrollment. Retry.")
    print("Retired" if args.retire else "Enrolled", args.name, "in",args.region)


if __name__=="__main__":
    main()
