"""
CSV formula injection protection for PQCheck.

Adapted from the existing xIPHER CSV sanitization approach.
"""

DANGEROUS_PREFIXES = "=+-@"
LEADING_IGNORABLE_CHARS = " \t\r\n\v\f\x00"


def sanitize_csv_value(value):
    """
    Sanitize CSV values to reduce spreadsheet formula injection risk.

    Prefix dangerous formulas with a single quote,
    including formulas preceded by whitespace or control characters.
    """
    if not isinstance(value, str) or not value:
        return value

    # Check for dangerous characters after leading whitespace/control chars.
    normalized = value.lstrip()
    normalized = normalized.lstrip(LEADING_IGNORABLE_CHARS).lstrip()

    if normalized and normalized[0] in DANGEROUS_PREFIXES:
        return "'" + value

    # Protect values starting directly with tab, CR, or LF.
    if value[0] in "\t\r\n":
        return "'" + value

    return value


def sanitize_csv_row(row):
    """
    Sanitize every value in a CSV row.
    """
    return [sanitize_csv_value(value) for value in row]