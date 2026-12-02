"""Looking at a message that a person was sent.

Most phishing does not arrive as a bare link. It arrives inside a message
that says hurry up, your account has a problem, click here before
something bad happens.

This module takes a pasted message apart. It finds the links in it, and
it points at the words in the message that make people act without
thinking.

Two things are kept apart on purpose:

  * what a link is, which comes from the model and the intelligence
    sources and is evidence
  * what a message says, which comes from a list of words and is a hint
    at best

The wording checks are a plain list of words and phrases. They are not a
trained model and they are not presented as one. A message can be
perfectly ordinary and still use those words.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# Words that ask somebody to act before they think.
URGENCY_WORDS = (
    "urgent", "immediately", "right away", "as soon as possible", "act now",
    "expires", "expiring", "expire today", "last warning", "final notice",
    "within 24 hours", "within 48 hours", "hurry", "don't delay", "do not delay",
    "limited time", "only today", "suspended", "will be closed", "deactivated",
)

# Words that ask for something a person should never hand over.
CREDENTIAL_WORDS = (
    "password", "passcode", "otp", "one-time code", "verification code",
    "security code", "2fa", "two-factor", "cvv", "card number", "pin",
    "login details", "sign in", "log in", "confirm your identity",
    "verify your account", "update your details", "confirm your details",
)

# Words that say a payment is needed.
PAYMENT_WORDS = (
    "invoice", "payment", "refund", "outstanding", "overdue", "billing",
    "subscription", "charge", "unpaid", "settlement",
)

# Words that say there is a problem with an account.
THREAT_WORDS = (
    "suspended", "locked", "blocked", "breach", "unauthorized", "unauthorised",
    "unusual activity", "security alert", "compromised", "fraud", "warning",
    "verify", "verification", "invalid", "expired",
)

# Words that tell somebody to keep it quiet.
SECRECY_WORDS = (
    "do not share", "don't share", "keep this confidential", "do not tell",
    "don't tell", "do not forward", "don't forward", "no one else",
    "do not mention", "don't mention",
)

# The categories of wording, with how much each one matters.
WORD_GROUPS = (
    ("urgency", URGENCY_WORDS),
    ("asking for credentials", CREDENTIAL_WORDS),
    ("asking for payment", PAYMENT_WORDS),
    ("saying there is a problem", THREAT_WORDS),
    ("asking for secrecy", SECRECY_WORDS),
)

# A link inside a message. It stops at the punctuation that usually
# follows a link in an email or a text message.
URL_PATTERN = re.compile(
    r"""(?i)\b((?:https?://|www\.)[^\s<>"'`()\[\]{}]+)""")

# The trailing punctuation that is usually part of the sentence and not
# part of the link.
TRAILING = ".,;:!?)]}>'\"…"


@dataclass
class LanguageSignal:
    """One thing about the wording of the message."""

    category: str
    phrase: str
    count: int = 1

    def to_dict(self) -> dict:
        return {"category": self.category, "phrase": self.phrase, "count": self.count}


@dataclass
class MessageAnalysis:
    """What was found in a message."""

    links: list[str] = field(default_factory=list)
    signals: list[LanguageSignal] = field(default_factory=list)
    words: int = 0
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "links": list(self.links),
            "signals": [item.to_dict() for item in self.signals],
            "words": self.words,
            "note": self.note,
        }


def find_links(text: str) -> list[str]:
    """Pull the links out of a message.

    The same link twice is only reported once, because checking it twice
    tells nobody anything new.
    """
    found = []
    seen = set()
    for match in URL_PATTERN.finditer(text or ""):
        url = match.group(1).rstrip(TRAILING)
        # a bracket that was balanced inside the link stays, one that was
        # cut off by the end of the sentence goes
        while url.endswith(")") and url.count("(") < url.count(")"):
            url = url[:-1]
        if not url:
            continue
        key = url.lower().rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        found.append(url)
    return found


def language_signals(text: str) -> list[LanguageSignal]:
    """The wording in a message that pushes somebody to act.

    These are plain word lists. They say what a message is doing, not
    whether it is dishonest.
    """
    lowered = (text or "").lower()
    signals: list[LanguageSignal] = []
    for category, phrases in WORD_GROUPS:
        for phrase in phrases:
            count = lowered.count(phrase)
            if count:
                signals.append(LanguageSignal(category=category, phrase=phrase,
                                              count=count))
    signals.sort(key=lambda item: (-item.count, item.category))
    return signals


def analyse_message(text: str) -> MessageAnalysis:
    """Take a message apart."""
    analysis = MessageAnalysis(
        links=find_links(text),
        signals=language_signals(text),
        words=len((text or "").split()),
    )
    analysis.note = (
        "The wording checks are a plain list of phrases, not a trained "
        "model. They show what a message is asking you to do. They do not "
        "show that the message is dishonest, and a perfectly honest "
        "message can use the same words."
    )
    return analysis
