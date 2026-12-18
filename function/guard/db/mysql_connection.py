"""Thread-local authenticated connections for the Compass MySQL endpoint."""
import base64
import json
import os
import ssl
import threading
from pathlib import Path

import pymysql

_local = threading.local()


def tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.load_verify_locations(cafile=str(Path(__file__).with_name("mysql_endpoint.pem")))
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


def connection():
    # One session per active thread. Never reconnect in the middle of a transaction.
    conn = getattr(_local, "connection", None)
    if conn and conn.open:
        try:
            conn.ping(reconnect=False)
            return conn
        except pymysql.Error:
            conn.close()
    import oci
    signer = oci.auth.signers.get_resource_principals_signer()
    bundle = oci.secrets.SecretsClient({}, signer=signer).get_secret_bundle(
        os.environ["COMPASS_DB_SECRET"]).data
    credentials = json.loads(base64.b64decode(bundle.secret_bundle_content.content))
    _local.connection = pymysql.connect(
        host=credentials["host"], user=credentials["user"], password=credentials["password"],
        database="compass", charset="utf8mb4", connect_timeout=5, read_timeout=25,
        write_timeout=25, autocommit=True, ssl=tls_context())
    return _local.connection


def close_connection():
    conn = getattr(_local, "connection", None)
    if conn and conn.open:
        conn.close()
