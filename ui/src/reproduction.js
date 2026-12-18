const calls = new Map([
  ...["get_user", "list_api_keys", "list_auth_tokens", "list_customer_secret_keys", "list_db_credentials"]
    .map(op => [op, ["identity.IdentityClient", "user"]]),
  ["get_instance", ["core.ComputeClient", "instance"]],
  ["get_vcn", ["core.VirtualNetworkClient", "vcn"]],
  ["get_subnet", ["core.VirtualNetworkClient", "subnet"]],
  ["get_security_list", ["core.VirtualNetworkClient", "securitylist"]],
  ["get_vault", ["key_management.KmsVaultClient", "vault"]],
  ["list_logs", ["logging.LoggingManagementClient", "loggroup"]],
]);

// Never interpolate arbitrary operations, stack traces or error text into executable code.
export function reproduction(entry) {
  const call = calls.get(entry.operation);
  if (!call || !/^[a-z0-9-]+$/.test(entry.region || "")) return null;
  const [client, kind] = call;
  const id = kind === "loggroup"
    ? entry.error?.match(/\bocid1\.loggroup\.[a-zA-Z0-9._-]+/)?.[0] || entry.resource_id
    : entry.resource_id;
  if (!id?.startsWith("ocid1." + kind + ".") || !/^[a-zA-Z0-9._-]+$/.test(id)) return null;
  return `import os
from pathlib import Path
import oci

config = oci.config.from_file(profile_name=os.getenv("OCI_PROFILE", "DEFAULT"))
config["region"] = "${entry.region}"
options = {}
if config.get("security_token_file"):
    token = Path(config["security_token_file"]).expanduser().read_text().strip()
    key = oci.signer.load_private_key_from_file(config["key_file"], config.get("pass_phrase"))
    options["signer"] = oci.auth.signers.SecurityTokenSigner(token, key)

client = oci.${client}(config, **options)
response = client.${entry.operation}("${id}")
print("HTTP", response.status)`;
}
