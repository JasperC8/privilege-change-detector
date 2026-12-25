"""Review Windows group additions against approved changes in exported CSV files."""
import argparse
import csv
import json
from datetime import datetime, timezone
from datetime import timedelta
from pathlib import Path

DEMO = Path(__file__).parent / "examples"

SENSITIVE = {"administrators", "domain admins", "enterprise admins", "schema admins"}
EVENTS = {"4728": "global", "4732": "local", "4756": "universal"}


def read_rows(path, fields):
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = csv.reader(f, strict=True)
        if next(rows, None) != fields.split(","):
            raise ValueError(f"{path.name} requires {fields}")
        for row in rows:
            if not row:
                continue
            values = [field.strip() for field in row]
            if len(values) != len(fields.split(",")) or any(
                not value.isprintable() for value in values
            ):
                raise ValueError(f"Invalid row at {path.name} line {rows.line_num}")
            yield values


def timestamp(value):
    when = datetime.fromisoformat(value)
    if when.tzinfo is None:
        raise ValueError("Include Z or a UTC offset in timestamps")
    return when.astimezone(timezone.utc)


def identity(host, actor, member, group):
    if not all((host, actor, member, group)):
        raise ValueError("Host, actor, member and group are required")
    return tuple(item.casefold() for item in (host, actor, member, group))


def load_approvals(path):
    approvals = {}
    fields = "ticket,host,actor,member,group,start,end"
    for ticket, host, actor, member, group, start, end in read_rows(path, fields):
        key = identity(host, actor, member, group)
        begin, finish = timestamp(start), timestamp(end)
        if not ticket or begin >= finish:
            raise ValueError("Expected ticket and a positive approval interval")
        approvals.setdefault(key, []).append((begin, finish, ticket))
    return approvals


def analyse(events, changes):
    approvals = load_approvals(changes)
    reviews = []
    count = 0
    fields = "timestamp,event_id,host,actor,member,group"
    for stamp, event_id, host, actor, member, group in read_rows(events, fields):
        when = timestamp(stamp)
        if not event_id.isdecimal():
            raise ValueError("Expected numeric event ID")
        count += 1
        if event_id not in EVENTS:
            continue
        key = identity(host, actor, member, group)
        if key[-1] not in SENSITIVE:
            continue
        tickets = sorted({ticket for start, end, ticket in approvals.get(key, [])
                          if start <= when < end})
        local = when.astimezone(timezone(timedelta(hours=10)))
        outside = local.weekday() >= 5 or not 8 <= local.hour < 18
        priority = "HIGH" if not tickets else "REVIEW" if outside else "INFO"
        reviews.append({"priority": priority, "time": when.isoformat(), "host": host,
                        "actor": actor, "member": member, "group": group,
                        "event_id": event_id, "tickets": tickets, "outside_hours": outside})
    priority_order = {"HIGH": 0, "REVIEW": 1, "INFO": 2}
    reviews.sort(key=lambda item: (priority_order[item["priority"]], item["time"]))
    return {"events": count, "changes": reviews}


def render(result):
    lines = [f"{result['events']} events | {len(result['changes'])} sensitive additions"]
    for row in result["changes"]:
        ticket = ", ".join(row["tickets"]) or "no matching approval"
        label = " | after hours" if row["outside_hours"] else ""
        lines.append("{priority}  {time}  {host}  {actor} added {member} to {group}".format(**row)
                     + " | " + ticket + label)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", nargs="?", type=Path)
    parser.add_argument("approvals", nargs="?", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if bool(args.events) != bool(args.approvals):
        parser.error("Supply both files or neither for the demo")
    try:
        result = analyse(args.events or DEMO / "events.csv", args.approvals or DEMO / "approvals.csv")
    except (ValueError, OSError, csv.Error) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render(result))


if __name__ == "__main__":
    main()
