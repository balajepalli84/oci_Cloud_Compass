import csv
import io
import re
from decimal import Decimal, InvalidOperation


TARGET = re.compile(r"ocid1\.(?:compartment|tenancy)\.[A-Za-z0-9_.-]+")


def amount(value):
    if value is None or not value.strip():
        return None
    try:
        parsed = Decimal(value)
    except InvalidOperation:
        return None
    return str(parsed) if parsed.is_finite() else None


def read_budget_snapshot(text):
    reader = csv.DictReader(io.StringIO(text, newline=""))
    columns = {key: re.sub(r"[^a-z]", "", key.lower()) for key in reader.fieldnames or []}
    if "budgetname" not in columns.values():
        raise ValueError("Budget snapshot is missing the Budget Name column")
    unique = {}
    for row in reader:
        fields = {name: row[key] for key, name in columns.items()}
        name = fields.get("budgetname")
        if not name or (fields.get("lifecyclestate") or "").upper() not in ("", "ACTIVE"):
            continue
        record = {
            "name": name, "id": fields.get("budgetocid"), "period": fields.get("resetperiod"),
            "current": amount(fields.get("currentspend")),
            "forecast": amount(fields.get("forecastedspend")),
            "limit": amount(fields.get("amount")),
            "targets": sorted(set(TARGET.findall(fields.get("targets") or "")))
            if (fields.get("targettype") or "").upper() == "COMPARTMENT" else [],
        }
        key = record["id"] or (name, tuple(record["targets"]))
        unique[key] = record
    return list(unique.values())


def compartment_budget_records(summaries):
    records = []
    for item in summaries:
        if item.lifecycle_state != "ACTIVE" or item.target_type != "COMPARTMENT":
            continue
        targets = item.targets or ([item.target_compartment_id] if item.target_compartment_id else [])
        records.append({
            "name": item.display_name, "id": item.id, "period": item.reset_period,
            "current": amount(str(item.actual_spend)) if item.actual_spend is not None else None,
            "forecast": amount(str(item.forecasted_spend)) if item.forecasted_spend is not None else None,
            "limit": amount(str(item.amount)) if item.amount is not None else None,
            "targets": sorted(set(targets)),
        })
    return records


def applicable_budgets(rows, tenancies, compartments, known_paths):
    scope = bool(tenancies or compartments)

    def matches(path):
        parts = path.split("/", 2)
        return (path.startswith("/") and len(parts) > 1 and bool(parts[1])
                and (not tenancies or parts[1] in tenancies)
                and (not compartments or any(path == root or path.startswith(root + "/") for root in compartments)))

    def spend_order(row):
        return -Decimal(row["current"] or "0"), row["name"]

    applicable = []
    for row in rows:
        paths = [known_paths.get(target) for target in row["targets"]]
        if scope and (not paths or not all(path and matches(path) for path in paths)):
            continue
        applicable.append({key: row[key] for key in ("id", "name", "period", "current", "forecast", "limit")}
                          | {"paths": sorted(set(path for path in paths if path))})
    return sorted(applicable, key=spend_order)[:10]
