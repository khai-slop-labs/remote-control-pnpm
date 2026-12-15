"""The states GitHub gives a repository security advisory, and the word for all of them.

They sit apart from the code that acts on them because three concerns read the
same vocabulary and none of them owns it: `lib/advisories.py` validates a
requested state against it, `lib/redaction.py` turns on one member of it, and
`lib/reach.py` asks which members GitHub keeps private.
"""

from __future__ import annotations

STATES = frozenset({"triage", "draft", "published", "closed"})
"""Every state GitHub documents for a repository security advisory.

`triage` is a report nobody has acted on, which is the queue an agent is for.
"""

ANY_STATE = "any"
"""What a request says to mean every state. GitHub's own filter has no such value."""

PUBLISHED = "published"
"""The one state GitHub discloses to anybody."""

CLOSED = "closed"
"""The state that declines a report, which discloses nothing by reaching it."""
