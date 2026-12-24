"""Plans for DNS changes. Nothing here writes; the caller sends the returned changes."""

from cft.api import CfError, Change

AUTO_TTL = 1  # the only TTL Cloudflare uses for proxied records


def plan_set(client, zone, ip):
    """Proxied A record for the root and a proxied CNAME for www."""
    root = zone["name"]
    www = f"www.{root}"
    # Both names are checked before anything is returned, so a conflict on www also leaves the
    # root record alone.
    return [
        _upsert(client, zone, "A", root, ip, conflicts={"AAAA", "CNAME"}),
        _upsert(client, zone, "CNAME", www, root, conflicts={"A", "AAAA", "NS"}),
    ]


def _upsert(client, zone, kind, name, content, conflicts):
    path = f"/zones/{zone['id']}/dns_records"
    records = client.list_all(path, {"name.exact": name, "per_page": 100})
    # Filtered again here: a filter the API ignored must not lead to changes in other records.
    records = [r for r in records if r["name"] == name]
    blocking = sorted({r["type"] for r in records} & conflicts)
    if blocking:
        raise CfError(f"{name} already has {', '.join(blocking)} records; remove them first")
    current = [r for r in records if r["type"] == kind]
    if len(current) > 1:
        raise CfError(f"{name} has {len(current)} {kind} records; not guessing which to replace")

    body = {"type": kind, "name": name, "content": content, "ttl": AUTO_TTL, "proxied": True}
    text = f"{kind} {name} -> {content} (proxied)"
    if not current:
        return Change("create", text, "POST", path, body)
    old = current[0]
    if old["content"] == content and old["proxied"]:
        return Change("unchanged", text)
    was = f"{old['content']}{'' if old['proxied'] else ', not proxied'}"
    return Change("update", f"{text}, was {was}", "PATCH", f"{path}/{old['id']}", body)


def plan_replace_ip(client, zone, old, new):
    path = f"/zones/{zone['id']}/dns_records"
    records = client.list_all(path, {"type": "A", "per_page": 100})
    moving = [r for r in records if r["type"] == "A" and r["content"] == old]
    # Cloudflare refuses identical records. Found here, it stops the domain before the first change.
    present = {r["name"] for r in records if r["type"] == "A" and r["content"] == new}
    if both := sorted({r["name"] for r in moving} & present):
        raise CfError(f"{', '.join(both)} already has both addresses; delete the {old} record")
    return [
        # Only the address changes, so TTL, proxy status, comments and tags are not sent. The type
        # is, because the API schema cannot tell what kind of record a lone "content" belongs to.
        Change(
            "update",
            f"A {r['name']} {old} -> {new}",
            "PATCH",
            f"{path}/{r['id']}",
            {"type": "A", "content": new},
        )
        for r in moving
    ]
