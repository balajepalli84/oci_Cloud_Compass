import base64
import csv
import gzip
import hashlib
import io
import json
import re
import zlib
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

if __package__:
    from .budgets import applicable_budgets
else:
    from budgets import applicable_budgets


REPORT = re.compile(r"FOCUS Reports/\d{4}/\d{2}/\d{2}/[^\x00]+\.csv\.gz\Z")
def defined_tag_data(value):
    try:
        tags = json.loads(value or "{}")
    except ValueError:
        return ""
    if tags is None:
        tags = {}
    if not isinstance(tags, dict):
        return ""
    defined = {}
    for label, value in tags.items():
        namespace, _, name = label.partition(".")
        if namespace and namespace.casefold() != "null" and name and isinstance(value, str):
            defined[label.casefold()] = value
    return json.dumps(defined, sort_keys=True, separators=(",", ":"))


def rollup(stream, filename, *, include_tags=True, hourly=None):
    by_day = defaultdict(Counter)
    latest = ""
    with gzip.GzipFile(fileobj=stream) as zipped, io.TextIOWrapper(zipped, encoding="utf-8-sig", newline="") as text:
        reader = csv.DictReader(text)
        columns = {name.strip().lower(): name for name in (reader.fieldnames or [])}
        for required in ("chargeperiodstart", "billingcurrency", "effectivecost"):
            if required not in columns:
                raise ValueError("Missing CSV column " + required)
        fields = ("chargeperiodstart", "billingcurrency", "effectivecost", "oci_compartmentid",
                  "servicename", "resourceid", "resourcename")
        missing_column = object()
        stamp_col, currency_col, amount_col, compartment_id_col, service_col, resource_col, name_col = (
            columns.get(name, missing_column) for name in fields
        )
        tenant_cols = [columns[name] for name in ("sourcetenantname", "source_tenant_name", "subaccountname", "subaccountid")
                       if name in columns]
        path_cols = [columns[name] for name in ("oci_compartmentpath", "oci_compartmentname") if name in columns]
        region_cols = [columns[name] for name in ("region", "regionid", "regionname") if name in columns]
        tags_col = columns.get("tags") if include_tags else None

        def first_value(row, candidates):
            for column in candidates:
                value = (row[column] or "").strip()
                if value:
                    return value
            return ""

        source_tenant = next((part for part in filename.split("/") if part.startswith("ocid1.tenancy.")), "")
        for row in reader:
            stamp = (row[stamp_col] or "").strip()
            day = date.fromisoformat(stamp[:10]).isoformat()
            latest = max(latest, stamp)
            currency = (row[currency_col] or "").strip()
            if not re.fullmatch(r"[A-Z]{3}", currency):
                raise ValueError("Invalid billing currency")
            compartment_id = (row.get(compartment_id_col) or "").strip()
            key = (
                first_value(row, tenant_cols) or source_tenant or "Unassigned",
                first_value(row, path_cols) or compartment_id or "Unassigned",
                first_value(row, region_cols) or "Unassigned",
                currency, (row.get(service_col) or "").strip() or "Unassigned",
                (row.get(resource_col) or "").strip(), compartment_id, (row.get(name_col) or "").strip(),
            )
            if tags_col:
                key += (defined_tag_data(row[tags_col]),)
            amount = Decimal((row[amount_col] or "").strip() or "0")
            if not amount.is_finite():
                raise ValueError("Invalid effective cost")
            by_day[day][key] += amount
            if hourly is not None:
                instant = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                instant = instant.replace(tzinfo=instant.tzinfo or timezone.utc).astimezone(timezone.utc)
                if instant.date().isoformat() != day:
                    raise ValueError("Charge timestamp does not match its UTC billing day")
                hour = instant.replace(minute=0, second=0, microsecond=0).isoformat()
                hourly[day][(hour, *key)] += amount
    return by_day, latest


def pack(items):
    # Keep each NoSQL row safely below the 512-KB row limit, even for large reports.
    items = list(items)
    if not items:
        return
    raw = json.dumps(items, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    result = base64.b64encode(zlib.compress(raw, 3)).decode("ascii")
    if len(result) <= 230000:
        yield result
        return
    midpoint = len(items) // 2
    if not midpoint:
        raise ValueError("Single aggregate exceeds the NoSQL payload limit")
    yield from pack(items[:midpoint])
    yield from pack(items[midpoint:])


def unpack(payload):
    return json.loads(zlib.decompress(base64.b64decode(payload)))


def service_spend(rows):
    totals = Counter()
    locations = defaultdict(Counter)
    names = {}
    for tenant, compartment, region, currency, service, _, compartment_id, *payload in rows:
        if currency != "USD":
            continue
        key = tenant, service
        cost = Decimal(payload[-1])
        totals[key] += cost
        identity = compartment_id or compartment
        locations[key][(identity, region)] += cost
        if compartment and not compartment.startswith("ocid1."):
            names[tenant, identity] = compartment
    return totals, locations, names


def service_anomalies(previous, current, previous_day, day, paths):
    before, before_locations, previous_names = previous
    after, after_locations, current_names = current
    anomalies = []
    for (tenant, service) in before.keys() | after.keys():
        key = tenant, service
        increase = after[key] - before[key]
        if increase <= Decimal("50"):
            continue
        old, new = before_locations[key], after_locations[key]
        lookup = paths.get("childTenancies", {}).get(tenant, paths.get("paths", {}))
        details = []
        for compartment, region in sorted(old.keys() | new.keys(), key=lambda loc: (old[loc] - new[loc], loc)):
            if new[compartment,region] == old[compartment,region]:
                continue
            name = current_names.get((tenant,compartment)) or previous_names.get((tenant,compartment)) or compartment
            chain, _ = path_info(tenant, compartment, name, lookup)
            details.append({"compartment":chain[-1], "compartmentId":compartment if compartment.startswith("ocid1.") else "",
                            "region":region, "previous":str(old[compartment,region]), "current":str(new[compartment,region]),
                            "increase":str(new[compartment,region]-old[compartment,region])})
        anomalies.append({"id": hashlib.sha256(json.dumps([day, tenant, service]).encode()).hexdigest(),
                          "day":day, "previousDay":previous_day, "tenancy":tenant, "service":service,
                          "previous":str(before[key]), "current":str(after[key]), "increase":str(increase), "locations":details})
    return sorted(anomalies, key=lambda item: (-Decimal(item["increase"]), item["tenancy"], item["service"]))


def file_key(filename):
    # Leave room for the date and chunk components of the 64-byte NoSQL key.
    return base64.urlsafe_b64encode(hashlib.sha256(filename.encode("utf-8")).digest()[:24]).decode("ascii")


MAX_REPORT_DAYS = 93


def compact_charge_blocks(blocks):
    totals = {}
    for block in blocks:
        for row in unpack(block):
            dimensions = (*row[:-1], "") if len(row) == 8 else tuple(row[:-1])
            cost = Decimal(row[-1])
            # Keep charges and credits separate so canceled charges still appear in drilldowns.
            key = (dimensions, cost.compare(0))
            totals[key] = totals.pop(key, 0) + cost
    return list(pack([*dimensions, str(total)] for (dimensions, _), total in totals.items()))


def select_days(start, end):
    first, last = date.fromisoformat(start), date.fromisoformat(end)
    count = (last - first).days + 1
    if count < 1 or count > MAX_REPORT_DAYS:
        raise ValueError(f"Choose a date range between 1 and {MAX_REPORT_DAYS} days.")
    return [(first + timedelta(days=offset)).isoformat() for offset in range(count)]


def filter_values(filters, key):
    values = filters.get(key) or ()
    return frozenset([values] if isinstance(values, str) else values)


def build_compartment_paths(root, compartments):
    nodes = {item.id: item for item in compartments if item.name}
    paths = {root: []}
    for identifier in nodes:
        chain = {}
        current = identifier
        while current not in paths and current in nodes and current not in chain:
            node = nodes[current]
            chain[current] = node.name
            current = node.compartment_id
        if current in paths:
            parts = paths[current]
            for current, name in reversed(chain.items()):
                parts = [*parts, name]
                paths[current] = parts
    return paths


def path_info(tenant, identifier, name, paths):
    if identifier in paths:
        parts = paths[identifier]
    elif identifier.startswith("ocid1.tenancy."):
        parts = []
    elif " / " in name or name.startswith("/"):
        parts = [part.strip() for part in name.split("/") if part.strip()]
        if parts and parts[0] == tenant:
            parts = parts[1:]
    else:
        parts = None
    mapped = parts is not None
    if not mapped:
        parts = ["[Path unavailable]", name if name and not name.startswith("ocid1.") else "Unassigned"]
    chain = (tenant, *parts)
    prefixes = tuple("/" + "/".join(chain[:size]) for size in range(1, len(chain) + 1))
    return prefixes, mapped


def breakdown(values, keep=()):
    positive = [(label, amount) for label, amount in values.most_common() if amount > 0]
    selected = [item for item in positive if item[0] in keep]
    remaining = [item for item in positive if item[0] not in keep]
    shown = sorted([*selected, *remaining[:max(0, 8 - len(selected))]],
                   key=lambda item: item[1], reverse=True)
    return {
        "items": [[label, str(amount)] for label, amount in shown],
        "other": str(sum(amount for _, amount in positive) - sum(amount for _, amount in shown)),
        "otherCount": len(positive) - len(shown),
        "credits": str(sum(amount for amount in values.values() if amount < 0)),
    }


def compartment_group(chain, name, selected):
    if selected:
        # Use ancestors to match a row, then group it once by its own charge path.
        return chain[-1] if name in selected or not selected.isdisjoint(chain) else None
    return chain[1] if len(chain) > 1 else chain[0] + " (direct charges)"


def dashboard(days, filters, by_day, budgets, paths=None):
    hierarchy = paths or {}
    paths = hierarchy.get("paths", hierarchy)
    tenancy = hierarchy.get("tenancy")
    known_paths = {identifier: "/" + "/".join([tenancy, *names]) for identifier, names in paths.items()} if tenancy else {}
    child_paths = hierarchy.get("childTenancies", {})
    for child, lookup in child_paths.items():
        known_paths.update({identifier: "/" + "/".join([child, *names]) for identifier, names in lookup.items()})
    dimensions = ("tenancy", "compartment", "region", "service", "resource")
    selected = {key: filter_values(filters, key) for key in dimensions}
    resource_ocid = filters.get("resourceOcid")
    namespace = filters.get("tagNamespace")
    tag_key = (namespace + "." + filters["tagName"]).casefold() if namespace else None
    tag_value = filters.get("tagValue")
    known_tag_rows = unknown_tag_rows = 0
    options = {key: set() for key in ("tenancy", "compartment", "region", "service", "currency")}
    currency_totals = Counter()
    chart_totals = defaultdict(lambda: {key: Counter() for key in (*dimensions, "day")})
    resource_ids = defaultdict(set)
    resource_details = defaultdict(dict)
    compartment_ids = defaultdict(set)
    unresolved = defaultdict(set)
    unresolved_costs = defaultdict(dict)
    path_cache = {}
    available_days = []
    latest = ""
    for day in days:
        rows, recent = by_day[day]
        if rows:
            available_days.append(day)
        latest = max(latest, recent)
        for tenant, name, region, currency, service, resource, identifier, *payload in rows:
            resource_name = payload[0] if len(payload) > 1 else ""
            cost = payload[-1]
            options["tenancy"].add(tenant)
            if selected["tenancy"] and tenant not in selected["tenancy"]:
                continue
            path_key = (tenant, identifier, name)
            if path_key not in path_cache:
                chain, mapped = path_info(*path_key, child_paths.get(tenant, paths))
                path_cache[path_key] = chain, mapped, compartment_group(chain, name, selected["compartment"])
            chain, mapped, group = path_cache[path_key]
            if identifier and mapped and identifier not in known_paths:
                known_paths[identifier] = chain[-1]
            options["compartment"].update(chain)
            options["region"].add(region)
            options["service"].add(service)
            options["currency"].add(currency)
            if (group is None or (selected["region"] and region not in selected["region"])
                    or (selected["service"] and service not in selected["service"])
                    or (resource_ocid and resource != resource_ocid)
                    or (selected["resource"] and resource not in selected["resource"])):
                continue
            if tag_key:
                if not resource:
                    continue
                if len(payload) < 3 or not payload[1]:
                    unknown_tag_rows += 1
                    continue
                known_tag_rows += 1
                if json.loads(payload[1]).get(tag_key) != tag_value:
                    continue
            amount = Decimal(cost)
            currency_totals[currency] += amount
            charts = chart_totals[currency]
            for dimension, label in zip((*dimensions, "day"), (tenant, group, region, service, resource, day)):
                if label:
                    charts[dimension][label] += amount
            if resource:
                resource_ids[currency].add(resource)
                details = resource_details[currency].setdefault(resource, {})
                if resource_name and resource_name != resource:
                    details["name"] = resource_name
                if re.fullmatch(r"[a-z]{2}(?:-[a-z0-9]+)+-\d+", region):
                    details["region"] = region
            if identifier or name != "Unassigned":
                compartment_ids[currency].add((tenant, identifier or chain[-1]))
            if not mapped:
                unresolved[currency].add(tenant)
                if amount:
                    key = (tenant, name, identifier, service, region)
                    groups = unresolved_costs[currency]
                    if key not in groups:
                        groups[key] = {"amount": Decimal(0), "firstDay": day, "lastDay": day, "resources": set()}
                    charge = groups[key]
                    charge["amount"] += amount
                    charge["firstDay"] = min(charge["firstDay"], day)
                    charge["lastDay"] = max(charge["lastDay"], day)
                    if resource:
                        charge["resources"].add(resource)
    requested = filters.get("currency")
    units = currency_totals if (resource_ocid or selected["resource"]) and currency_totals else options["currency"]
    currency = requested if isinstance(requested, str) and requested else (
        "USD" if "USD" in units else next(iter(sorted(units)), "USD"))
    if not re.fullmatch(r"[A-Z]{3}", currency):
        raise ValueError("Choose a valid currency.")
    charts = chart_totals[currency]
    series = {key: [[label, str(amount)] for label, amount in values.most_common(10)]
              for key, values in charts.items() if key != "day"}
    if selected["resource"]:
        series["resource"] = [[label, str(amount)] for label, amount in charts["resource"].most_common()]
    series["tenancy"] = [[label, str(amount)] for label, amount in charts["tenancy"].most_common()]
    series["day"] = [[day, str(charts["day"][day])] for day in days]
    budget_rows = applicable_budgets(budgets["rows"], selected["tenancy"], selected["compartment"], known_paths)
    charge_groups = []
    for (tenant, name, identifier, service, region), charge in sorted(
            unresolved_costs[currency].items(), key=lambda item: (-abs(item[1]["amount"]), item[0])):
        resources = charge["resources"]
        resource_id = next(iter(resources)) if len(resources) == 1 else ""
        charge_groups.append({
            "tenancy": tenant, "compartment": name or "Unassigned", "compartmentId": identifier,
            "service": service, "region": region, "amount": str(charge["amount"]),
            "firstDay": charge["firstDay"], "lastDay": charge["lastDay"], "resourceCount": len(resources),
            "resourceId": resource_id, "resourceName": resource_details[currency].get(resource_id, {}).get("name", ""),
        })
    return {
        "total": str(currency_totals[currency]), "currency": currency, "resources": len(resource_ids[currency]),
        "compartments": len(compartment_ids[currency]), "latestCharge": latest, "charts": series,
        "resourceDetails": {label: resource_details[currency][label] for label, _ in series["resource"]},
        "currencyTotals": {unit: str(amount) for unit, amount in sorted(currency_totals.items())},
        "unmappedTenancies": sorted(unresolved[currency]),
        "unmappedCharges": charge_groups,
        "options": {key: sorted(values) for key, values in options.items()},
        "budgets": budget_rows, "budgetAsOf": budgets["asOf"],
        "breakdowns": {"region": breakdown(charts["region"]),
                       "compartment": breakdown(charts["compartment"], selected["compartment"])},
        "availableDays": available_days, "requestedDays": len(days),
        "tagCoverage": {"known": known_tag_rows, "unknown": unknown_tag_rows} if tag_key else None,
    }
