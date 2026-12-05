"""Unit V (OOP) - every phishing rule is an object.

BaseRule is an abstract class. FlagRule, ThresholdRule and KeywordRule inherit
from it and override check()/get_score() (polymorphism), so the detector can
treat all rules the same way.
"""

from abc import ABC, abstractmethod


class BaseRule(ABC):
    """Abstract rule: a name, a weight (points) and a human-readable reason."""

    rule_count = 0                                   # class variable

    def __init__(self, rule_id, name, weight, reason):
        self.rule_id = rule_id                       # object variables
        self.name = name
        self.weight = weight
        self.reason = reason
        BaseRule.rule_count += 1

    @abstractmethod
    def check(self, features):
        """Return True if this rule is triggered by the given features."""

    def get_score(self, features):
        return self.weight

    def get_reason(self, features):
        return self.reason.format(**features)

    def __str__(self):
        return "{} {} (weight {})".format(self.rule_id, self.name, self.weight)


class FlagRule(BaseRule):
    """Triggered when a 0/1 feature equals 1 (e.g. has_ip)."""

    def __init__(self, rule_id, name, weight, reason, feature):
        super().__init__(rule_id, name, weight, reason)
        self.feature = feature

    def check(self, features):
        return features[self.feature] == 1


class ThresholdRule(BaseRule):
    """Triggered when a numeric feature is bigger than or equal to a limit."""

    def __init__(self, rule_id, name, weight, reason, feature, limit):
        super().__init__(rule_id, name, weight, reason)
        self.feature = feature
        self.limit = limit

    def check(self, features):
        return features[self.feature] >= self.limit

    def get_reason(self, features):
        return self.reason.format(limit=self.limit, **features)


class KeywordRule(BaseRule):
    """One suspicious word = weight points, two or more words = weight + 1."""

    def check(self, features):
        return features["num_keywords"] >= 1

    def get_score(self, features):
        if features["num_keywords"] >= 2:
            return self.weight + 1
        return self.weight


def build_default_rules():
    """The full rule set. Change weights here to tune the detector."""
    return [
        FlagRule("R01", "IP address instead of domain", 4,
                 "The link uses a raw IP address ({host}) instead of a domain name.",
                 "has_ip"),
        FlagRule("R02", "URL shortener", 3,
                 "'{registered_domain}' is a URL shortener, so the real destination is hidden.",
                 "is_shortener"),
        FlagRule("R03", "Brand impersonation", 3,
                 "The brand name '{brand_found}' appears in '{host}', but the domain does not belong to it.",
                 "brand_mismatch"),
        FlagRule("R04", "'@' symbol in URL", 3,
                 "The URL contains '@', which can hide the real website.",
                 "has_at_symbol"),
        KeywordRule("R05", "Suspicious keywords", 2,
                    "The URL contains suspicious words: {keywords_text}."),
        FlagRule("R06", "Suspicious top-level domain", 2,
                 "The domain ends in '.{tld}', which is often used in phishing.",
                 "suspicious_tld"),
        FlagRule("R07", "Punycode / look-alike domain", 2,
                 "The domain '{host}' uses punycode and may imitate another website.",
                 "has_punycode"),
        ThresholdRule("R08", "Many subdomains", 2,
                      "The domain has {num_subdomains} subdomains (limit {limit}).",
                      "num_subdomains", 3),
        FlagRule("R09", "No HTTPS", 1,
                 "The link uses plain HTTP, so the connection is not encrypted.",
                 "uses_http_only"),
        ThresholdRule("R10", "Long URL", 1,
                      "The URL is {url_length} characters long (limit {limit}).",
                      "url_length", 75),
        ThresholdRule("R11", "Long domain name", 1,
                      "The domain name is {domain_length} characters long (limit {limit}).",
                      "domain_length", 30),
        ThresholdRule("R12", "Many hyphens in domain", 1,
                      "The domain has {num_hyphens_in_domain} hyphens (limit {limit}).",
                      "num_hyphens_in_domain", 2),
        ThresholdRule("R13", "Many digits in domain", 1,
                      "The domain has {num_digits_in_domain} digits (limit {limit}).",
                      "num_digits_in_domain", 4),
        ThresholdRule("R14", "Complex path or query", 1,
                      "The URL has {num_query_params} query parameters (limit {limit}).",
                      "num_query_params", 4),
        ThresholdRule("R15", "Many special characters", 1,
                      "The URL has {num_special_chars} special characters (limit {limit}).",
                      "num_special_chars", 8),
        FlagRule("R16", "Non-standard port", 1,
                 "The URL uses an explicit port number, which is unusual for normal websites.",
                 "has_port"),
    ]
