class PlecostError(Exception):
    """Base exception for Plecost."""


class NotWordPressError(PlecostError):
    """Target is not a WordPress site."""


class DatabaseNotFoundError(PlecostError):
    """CVE database not found. Run: plecost update-db"""


class HTTPError(PlecostError):
    """HTTP request failed."""


class DatabaseUpdateError(PlecostError):
    """The CVE database could not be updated."""


class DatabaseLockedError(DatabaseUpdateError):
    """Another update-db run holds the update lease."""


class IndexSignatureError(DatabaseUpdateError, ValueError):
    """The signed CVE index is missing, malformed or does not verify against a trusted key."""
