import re

GRANT = re.compile(r"^allow\s+group\s+(.+?)\s+to\s+manage\s+(all-resources|policies)\s+in\s+tenancy\s*(where\s+.+)?$", re.I)


def privileged_statement(statement):
    return GRANT.fullmatch(" ".join(statement.split()))
