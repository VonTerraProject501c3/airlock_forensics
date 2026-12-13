"""Text AIRLOCK attributes to an outside source, kept in one place (contract section 12).

Each quotation is copied word for word from the official publication and carries where it is:
title, number, date, chapter and page, and the DOI. Reports, the validation report and the docs
use these strings; ``tests/unit/test_citations.py`` checks every copy against them. AIRLOCK's
own explanation of a quotation is kept apart from it and never presented as the source's words.
"""

from __future__ import annotations

# NIST IR 8354, chapter 5, page 52: "Practitioners and stakeholders need to be aware of the
# following limitations with digital investigations:" followed by these three bullets. Checked
# against the PDF from the DOI below (SHA-256 8088e60ff2e14271bb48a40c53aa27b32eb3bb45c28cf66d
# f7f06bf1a2809269, created 2022-11-21).
NIST_IR_8354_LIMITATIONS: tuple[str, ...] = (
    "As with any crime scene, not all evidence may be discovered.",
    "When recovering deleted files, the results may include extraneous material.",
    "Examiners need to understand the meaning and significance of digital artifacts retrieved "
    "as they can change over different versions of operating systems or applications.",
)

NIST_IR_8354_CITATION = (
    "J. R. Lyle, B. Guttman, J. M. Butler, K. Sauerwein, C. Reed and C. E. Lloyd, "
    "Digital Investigation Techniques: A NIST Scientific Foundation Review, NIST IR 8354, "
    "National Institute of Standards and Technology, November 2022, chapter 5, page 52. "
    "doi:10.6028/NIST.IR.8354"
)
