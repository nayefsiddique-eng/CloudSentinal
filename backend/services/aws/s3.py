import json

from backend.services.aws.client import get_client

REQUIRED_PAB_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)

RESTRICTIVE_CONDITION_KEYS = {
    "aws:sourceip",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:principalorgid",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:vpcsourceip",
}


def list_buckets() -> list:
    s3 = get_client("s3")
    response = s3.list_buckets()
    return [b["Name"] for b in response.get("Buckets", [])]


def _get_public_access_block_config(bucket_name: str) -> dict[str, bool]:
    s3 = get_client("s3")
    try:
        pab = s3.get_public_access_block(Bucket=bucket_name)
        config = pab.get("PublicAccessBlockConfiguration", {})
        if not isinstance(config, dict):
            return {k: False for k in REQUIRED_PAB_KEYS}
        return {k: bool(config.get(k, False)) for k in REQUIRED_PAB_KEYS}
    except Exception:
        return {k: False for k in REQUIRED_PAB_KEYS}


def get_public_access_block_status(bucket_name: str) -> bool:
    config = _get_public_access_block_config(bucket_name)
    return all(config.get(k, False) for k in REQUIRED_PAB_KEYS)


def _is_wildcard_principal(principal: object) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws_principal = principal.get("AWS")
        if aws_principal == "*":
            return True
        if isinstance(aws_principal, list) and "*" in aws_principal:
            return True
    return False


def _has_restrictive_condition(condition: object) -> bool:
    """Return True if a policy Condition restricts access by network, org, or principal."""
    if not isinstance(condition, dict):
        return False
    for _, cond_map in condition.items():
        if not isinstance(cond_map, dict):
            continue
        for key in cond_map:
            if isinstance(key, str) and key.lower() in RESTRICTIVE_CONDITION_KEYS:
                return True
    return False


def has_public_bucket_policy(bucket_name: str) -> bool:
    """Return True if the bucket policy contains an unconditioned Allow for Principal *."""
    s3 = get_client("s3")
    try:
        response = s3.get_bucket_policy(Bucket=bucket_name)
        raw_policy = response.get("Policy") if isinstance(response, dict) else None
        if not isinstance(raw_policy, str) or not raw_policy.strip():
            return False
        policy = json.loads(raw_policy)
    except Exception:
        return False

    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return False

    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        if not _is_wildcard_principal(stmt.get("Principal")):
            continue
        if _has_restrictive_condition(stmt.get("Condition")):
            continue
        return True

    return False


def is_bucket_public(bucket_name: str) -> bool:
    """Return True when the bucket has effective public exposure via ACL or policy."""
    s3 = get_client("s3")
    pab_config = _get_public_access_block_config(bucket_name)

    if all(pab_config.values()):
        return False

    if not (pab_config.get("BlockPublicAcls") and pab_config.get("IgnorePublicAcls")):
        acl = s3.get_bucket_acl(Bucket=bucket_name)
        for grant in acl.get("Grants", []):
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI", "")
            if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                return True

    if not (pab_config.get("BlockPublicPolicy") or pab_config.get("RestrictPublicBuckets")):
        if has_public_bucket_policy(bucket_name):
            return True

    return False


def is_versioning_enabled(bucket_name: str) -> bool:
    s3 = get_client("s3")
    response = s3.get_bucket_versioning(Bucket=bucket_name)
    return response.get("Status") == "Enabled"


def is_encryption_enabled(bucket_name: str) -> bool:
    s3 = get_client("s3")
    try:
        response = s3.get_bucket_encryption(Bucket=bucket_name)
        rules = response.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        return len(rules) > 0
    except s3.exceptions.ClientError:
        return False


def scan_s3_buckets() -> list:
    findings = []
    buckets = list_buckets()

    for bucket_name in buckets:
        try:
            block_enabled = get_public_access_block_status(bucket_name)
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "finding": "Block Public Access is disabled" if not block_enabled else "Block Public Access is enabled",
                "severity": "HIGH" if not block_enabled else "INFO",
                "category": "PUBLIC_ACCESS",
                "evidence": {"block_public_access_enabled": block_enabled},
                "status": "OPEN" if not block_enabled else "RESOLVED",
            })

            public_policy = has_public_bucket_policy(bucket_name)
            public = is_bucket_public(bucket_name)
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "finding": (
                    "Bucket is publicly accessible"
                    if public
                    else (
                        "Bucket policy allows public principal (mitigated by Public Access Block)"
                        if public_policy
                        else "Bucket is not public"
                    )
                ),
                "severity": "HIGH" if public else ("MEDIUM" if public_policy else "INFO"),
                "category": "PUBLIC_ACCESS",
                "evidence": {"public": public, "public_policy": public_policy},
                "status": "OPEN" if (public or public_policy) else "RESOLVED",
            })

            versioning = is_versioning_enabled(bucket_name)
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "finding": "Versioning is disabled" if not versioning else "Versioning is enabled",
                "severity": "MEDIUM" if not versioning else "INFO",
                "category": "DATA_PROTECTION",
                "evidence": {"versioning_enabled": versioning},
                "status": "OPEN" if not versioning else "RESOLVED",
            })

            encrypted = is_encryption_enabled(bucket_name)
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "finding": "Encryption is disabled" if not encrypted else "Encryption is enabled",
                "severity": "MEDIUM" if not encrypted else "INFO",
                "category": "DATA_PROTECTION",
                "evidence": {"encryption_enabled": encrypted},
                "status": "OPEN" if not encrypted else "RESOLVED",
            })
        except Exception as e:
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "finding": f"Scan error: {e}",
                "severity": "INFO",
                "category": "SCAN_ERROR",
                "evidence": {"error": str(e)},
                "status": "ERROR",
            })
            continue

    return findings

