"""Built-in rules. Every rule is deterministic, offline, and independently testable."""

from .egress import EgressRule
from .financial import FinancialRule
from .injection import SIGNATURES, scan_text
from .payload import PayloadRule, TaintRule
from .scope import ScopeRule
from .schema import SchemaRule
from .duplicate import DuplicateRule
from .authority import AuthorityRule
from .conditions import ConditionsRule
from .fanin import FanInRule
from .provenance import ProvenanceRule
from .readback import ReadbackRule
from .velocity import VelocityRule

__all__ = [
    "EgressRule",
    "FinancialRule",
    "PayloadRule",
    "SchemaRule",
    "ScopeRule",
    "TaintRule",
    "VelocityRule",
    "DuplicateRule",
    "ReadbackRule",
    "ProvenanceRule",
    "FanInRule",
    "AuthorityRule",
    "ConditionsRule",
    "SIGNATURES",
    "scan_text",
]


def default_rules():
    """The stock ruleset, ordered cheapest-and-most-decisive first."""
    return [SchemaRule(), TaintRule(), FinancialRule(), VelocityRule(), DuplicateRule(), PayloadRule(), EgressRule(),
            ScopeRule(), ReadbackRule(), ProvenanceRule(), FanInRule(),
            AuthorityRule(), ConditionsRule()]
