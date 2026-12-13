# Forensic practice: the law-enforcement view

For examinations that may be used in a criminal case. It sums up published practice in our own
words, ties each point to its source, and says what AIRLOCK does about it. A **Source** line
summarises what the cited section says; only text in quotation marks is the source's own words.
Laws and rules of evidence differ between countries and change; the examples below are not
complete. **It is not
legal advice.** Follow your agency's procedures and ask your prosecutor or legal adviser.

## 1. Authority

* **Practice.** Have lawful authority before you examine anything (a warrant or court order,
  consent, or a statutory power), and stay within its scope: the devices, the data and the
  offences it covers. If you find material outside that scope, stop and seek further authority
  before you go on.
* **Source.** ACPO Good Practice Guide for Digital Evidence, version 5, section 2.1, principle 4:
  the person in charge of the investigation has overall responsibility for making sure the law
  and the principles are followed. SWGDE 18-F-001-2.0, section 4: confirm proper legal authority
  before an examination; the authority may restrict what may be examined. The scope rules
  themselves come from your law and your authority.
* **AIRLOCK.** Session start and every analysis ask you to confirm your authority, and the case
  details record its reference (warrant, order or consent number). The steps you choose are
  recorded, so the run shows it stayed within what was authorised.

## 2. Preservation

* **Practice.** Do nothing that changes data a court may rely on. Where the original must be
  accessed, the person doing it must be competent and able to explain what they did and its
  effect.
* **Source.** ACPO version 5, section 2.1, principles 1 and 2. SWGDE 18-F-001-2.0, section 5:
  avoid examining the original where possible, protect the original evidence with a write
  blocker, and analyse a copy. ISO/IEC 27037:2012 gives guidelines for the identification,
  collection, acquisition and preservation of digital evidence (paywalled; not quoted).
* **AIRLOCK.** Every attached drive is read-only in software from the moment it appears, and the
  drive is never mounted for analysis; AIRLOCK counts the write requests the kernel sees (expected:
  0) and hashes the drive. This is a second layer: **use a hardware write blocker**, ideally one
  with a published NIST CFTT test report, and record it at session start.

## 3. Triage or a full copy

* **Practice.** A verified forensic image is the standard for evidence. Triage (a focused look at
  the original, keeping only records) can decide what to seize or examine in full, but its limits
  must be stated: if the device is returned or fails, the work cannot be checked again.
* **Source.** SWGDE 17-F-002-2.1, section 5: triage may take several rounds, a focused
  collection of relevant data is an acceptable practice, and the triage is documented in enough
  detail to repeat it. SWGDE 14-F-003-2.0, section 4.5: criminal cases often need a more
  exhaustive collection than civil or internal ones; section 5: every decision in a focused
  collection is documented. NIST IR 8354, chapter 5, page 52: three limitations of digital
  investigations that practitioners and stakeholders need to be aware of.
* **AIRLOCK.** *Copy first* makes an E01 or raw copy, checks it against the drive's hash, hashes
  the drive again and analyses the copy. *Read directly* keeps no copy and says so in every run
  and in the report. Choose copy first for anything that may go to court.

## 4. Chain of custody

* **Practice.** Keep an unbroken record of who held each item, when, where and why, from seizure
  to court and disposal. Exhibits are labelled, sealed and stored so that tampering would show.
* **Source.** SWGDE 18-F-001-2.0, sections 4.1 and 4.3: keep the chain of custody throughout the
  examination, including derived evidence. ACPO version 5, section 2.1, principle 3: a record of
  every process applied to digital evidence is kept, so that an independent third party could
  examine those processes and reach the same result.
* **AIRLOCK.** The run records the exhibit ID, the drive's model, serial number and hashes, the
  examiner, the clock check and every step's time, and signs a list of every result file with a key
  kept on the AIRLOCK drive. The physical exhibit's record stays in your custody system: note the
  run ID, the drive's hash and the signing key's fingerprint there.

## 5. Documentation and validated methods

* **Practice.** Record every action, tool and version, and use tools and methods that have been
  tested for the purpose, so that the work can be repeated and its reliability shown. In England
  and Wales, forensic science activities fall under a statutory code of practice.
* **Source.** ACPO version 5, section 2.1, principle 3. SWGDE 18-Q-001-2.1, section 2: tools are
  tested before casework, in house or by adopting another competent organisation's results.
  ISO/IEC 27041:2015 gives guidance on assuring that investigative methods are suitable and
  adequate, and ISO/IEC 17025:2017 the requirements laboratories are accredited against (both
  paywalled; not quoted). The Forensic Science Regulator's statutory Code of Practice for England
  and Wales, made under the Forensic Science Regulator Act 2021 (version 1 in force from
  2 October 2023; version 2 in force from 2 October 2025), section 24: every method is fit for
  purpose, shown by validation or by checking existing validation data against the forensic
  unit's own end-user requirements.
* **AIRLOCK.** `run.json` records every tool's exact command line, version and file hash, every
  step's outcome and the models and prompts used; a run can be replayed from it. AIRLOCK is **not**
  court-validated or accredited: its validation suite and known limitations are in the AIRLOCK
  documents, and they are no substitute for your lab's own validation.

## 6. Contraband and escalation

* **Practice.** Child sexual abuse material is handled only under your agency's procedures. Do not
  copy, move or show it outside them; stop, preserve and escalate. In the United States, for
  example, such material in a criminal case must stay in the care, custody and control of the
  government or the court (18 U.S.C. 3509(m)), with the defence given ample opportunity to
  inspect it at a government facility.
* **Source.** Your agency's procedures and the law of your country; 18 U.S.C. 3509(m)(1) and
  (m)(2) as one example.
* **AIRLOCK.** Pictures and video are screened before anything is kept or shown; flagged ones are
  deleted at once and never shown, and AIRLOCK never estimates anyone's age. A case hash list (for
  example from your agency) marks known files; when one matches, AIRLOCK offers escalation at once.
  `forensic-escalate` stops the analysis, freezes the copied files and records only the path,
  the finding ID and the hash, without opening, copying or deleting the file. For such cases,
  prefer your agency's own validated tools for the full examination.

## 7. Reporting and testimony

* **Practice.** Report what the evidence shows and how you know it; keep facts, interpretation and
  opinion apart; state the limits; be ready to explain the method and to have it repeated. Expert
  evidence must rest on reliable methods applied reliably.
* **Source.** In US federal courts, Federal Rule of Evidence 702 (as amended with effect from
  1 December 2023) and *Daubert v. Merrell Dow Pharmaceuticals, Inc.* (1993); in England and
  Wales, Part 19 (Expert evidence) of the Criminal Procedure Rules 2025. NIST IR 8354, chapter 5,
  page 52: three limitations of digital investigations; the AIRLOCK report quotes them word for
  word. ACPO version 5, section 2.1, principle 2: whoever accesses original data must be
  competent and able to explain in evidence what their actions did and why that matters.
* **AIRLOCK.** The report's facts are filled by code and cite finding IDs from `findings.jsonl`,
  the record everything else is made from. AI-drafted text is labelled, names its model and prompt
  by hash, and is a draft for you to check, never evidence. Account names are names of accounts,
  never a statement about who used them. The limitations section lists what the run could not
  show, and every error and deviation.

## Sources

* Association of Chief Police Officers (ACPO), *ACPO Good Practice Guide for Digital Evidence*,
  version 5, March 2012. Listed as live by the National Police Chiefs' Council, which records a
  review by the National Standards Assurance Board in March 2021 that kept it as current:
  https://knowledgehub.group/web/national-standards/live-standards/-/ddl_display/ddl/71443377/362284494/maximized
  (sign-in needed).
* Scientific Working Group on Digital Evidence (SWGDE), *Best Practices for Computer Forensic
  Acquisitions*, SWGDE 17-F-002-2.1, version 2.1, 5 August 2025.
  https://www.swgde.org/documents/published-complete-listing/17-f-002-2-1/
* SWGDE, *Best Practices for Computer Forensic Examinations*, SWGDE 18-F-001-2.0, version 2.0,
  28 July 2025. https://www.swgde.org/documents/published-complete-listing/18-f-001-2/
* SWGDE, *Considerations for Focused Collection of Digital Evidence*, SWGDE 14-F-003-2.0,
  version 2.0, 20 November 2025 (version 1.0, 2014, was titled *Focused Collection and
  Examination of Digital Evidence*).
  https://www.swgde.org/documents/published-complete-listing/14-f-003-2-0/
* SWGDE, *Minimum Requirements for Testing Tools Used in Digital and Multimedia Forensics*,
  SWGDE 18-Q-001-2.1, version 2.1, 7 March 2024.
  https://www.swgde.org/documents/published-complete-listing/18-q-001-minimum-requirements-for-testing-tools-used-in-digital-and-multimedia-forensics/
* J. R. Lyle, B. Guttman, J. M. Butler, K. Sauerwein, C. Reed and C. E. Lloyd, *Digital
  Investigation Techniques: A NIST Scientific Foundation Review*, NIST IR 8354, National
  Institute of Standards and Technology, November 2022. doi:10.6028/NIST.IR.8354
* ISO/IEC 27037:2012, *Information technology — Security techniques — Guidelines for
  identification, collection, acquisition and preservation of digital evidence*, ISO and IEC,
  2012. https://www.iso.org/standard/44381.html (paywalled; not quoted)
* ISO/IEC 27041:2015, *Information technology — Security techniques — Guidance on assuring
  suitability and adequacy of incident investigative method*, ISO and IEC, 2015.
  https://www.iso.org/standard/44405.html (paywalled; not quoted)
* ISO/IEC 17025:2017, *General requirements for the competence of testing and calibration
  laboratories*, ISO and IEC, 2017. https://www.iso.org/standard/66912.html (paywalled; not
  quoted)
* Forensic Science Regulator, *Forensic science activities: statutory code of practice*,
  version 2, Home Office and Forensic Science Regulator, published 5 June 2025, in force from
  2 October 2025 (England and Wales).
  https://www.gov.uk/government/publications/forensic-science-activities-statutory-code-of-practice-version-2
* *The Criminal Procedure Rules 2025* (SI 2025/909), Part 19 (Expert evidence), in force from
  6 October 2025, replacing the Criminal Procedure Rules 2020 (England and Wales).
  https://www.legislation.gov.uk/uksi/2025/909/part/19/made
* United States: 18 U.S.C. § 3509(m), https://www.law.cornell.edu/uscode/text/18/3509; Federal
  Rule of Evidence 702, as amended with effect from 1 December 2023,
  https://www.uscourts.gov/forms-rules/current-rules-practice-procedure/federal-rules-evidence;
  *Daubert v. Merrell Dow Pharmaceuticals, Inc.*, 509 U.S. 579 (1993).

Check the current version of each before relying on it; this summary is not a substitute for the
documents, and it is not legal advice.
