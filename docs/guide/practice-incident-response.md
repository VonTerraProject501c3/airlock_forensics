# Forensic practice: the incident response view

For an organisation examining its own systems after a security incident: a compromised laptop, a
leaked file, a suspicious USB drive. It sums up published practice in our own words, ties each
point to its source, and says what AIRLOCK does about it. A **Source** line summarises what the
cited section says; only text in quotation marks is the source's own words.
**It is not legal advice.** When an incident may end in court, a dismissal or a report to a
regulator, involve your legal counsel early, and read the law-enforcement view too.

## 1. Authority

* **Practice.** Examine a system only with authority that covers it: your organisation's policy,
  the owner's consent, or a contract. Personal devices, personal accounts and employees' private
  data need more than ownership of the network. Privacy law (for example the EU GDPR) applies to
  what you find.
* **Source.** NIST SP 800-86, sections 2.3 and 2.4 (pages 2-4 to 2-6): forensic policy defines
  the roles and responsibilities of everyone who does or helps with forensics, and legal advisers
  review it. NIST SP 800-61r3, section 3.1, GV.RR-02 (page 13): incident response roles and
  responsibilities are documented in the organisation's policies, and the people involved are
  given the authority they need. SWGDE 14-F-003-2.0, section 4.8: proper authorisation is needed
  before accessing devices, particularly employee-owned ones.
* **AIRLOCK.** Session start and every analysis ask you to confirm your authority and record the
  answer. The case details record the authority reference.

## 2. Preservation

* **Practice.** Do not change what you examine. Collect the most short-lived data first (memory,
  network state) if you need it, then the disk. Keep the original untouched and work from a copy
  when you can.
* **Source.** NIST SP 800-86, section 3.1.2 (pages 3-3 and 3-4): plan the order of acquisition
  by likely value, volatility and effort (volatile data often comes first), verify the integrity
  of what was acquired, and examine only a copy when evidence may be needed in proceedings.
  RFC 3227, section 2.1: "When collecting evidence you should proceed from the volatile to the
  less volatile." ISO/IEC 27037:2012 gives guidelines for the identification, collection,
  acquisition and preservation of digital evidence (paywalled; not quoted).
* **AIRLOCK.** AIRLOCK examines drives after they are taken out of a system; it does **not**
  collect memory or anything from a running machine. Collect volatile data first with a tool
  made for it, before you power the system off. AIRLOCK keeps every attached drive read-only in
  software, never mounts it for analysis, counts the write requests the kernel sees, and hashes
  the drive. Use a hardware write blocker as well.

## 3. Triage or a full copy

* **Practice.** A full forensic copy is the default when the result may be challenged. A focused
  look (triage) is reasonable when time, scale or the question allow it, as long as the choice
  and its limits are written down. Deviations from best practice must be documented.
* **Source.** SWGDE 17-F-002-2.1, section 5: triage may take several rounds, a focused
  collection of relevant data is an acceptable practice, and the triage is documented in enough
  detail to repeat it; section 3: a deviation from best practice is documented. SWGDE
  18-F-001-2.0, section 5: avoid examining the original where possible and analyse a copy. SWGDE
  14-F-003-2.0, sections 4.1 and 5: a focused collection records its selection criteria,
  constraints, tools and known limitations, and guards against leaving out exculpatory evidence.
  NIST IR 8354, chapter 5, page 52: three limitations of digital investigations that
  practitioners and stakeholders need to be aware of.
* **AIRLOCK.** You choose *read directly* (triage, no copy kept; every run warns that nothing can
  be re-examined if the drive is returned) or *copy first* (an E01 or raw copy, checked against
  the drive's hash). The report states the mode and its limits.

## 4. Chain of custody

* **Practice.** Record who had the evidence, when, where and why, from collection to disposal.
  Label each item, keep it sealed and stored securely, and note every transfer.
* **Source.** NIST SP 800-86, section 3.1.2 (page 3-4): when evidence may be needed in legal or
  disciplinary proceedings, follow a clearly defined chain of custody: log everyone who had
  custody, what they did and when, and store the evidence securely. SWGDE 18-F-001-2.0, sections
  4.1 and 4.3: keep the chain of custody throughout the examination, including derived evidence.
* **AIRLOCK.** AIRLOCK records the digital side: the drive's model, serial number and hashes, the
  examiner, the time of every step, and a signed list of every result file. The paper record of
  the physical drive (seals, storage, transfers) stays yours; put the run ID and the drive's hash
  in it.

## 5. Documentation

* **Practice.** Record what you did, with which tools and versions, and what you found, so that
  someone else could repeat the work and reach the same result.
* **Source.** NIST SP 800-86, section 3.1.2 (page 3-4): keep a detailed log of every step taken
  to collect the data, including each tool used, so that other analysts can repeat it. SWGDE
  18-F-001-2.0, section 4.3: contemporaneous notes, including the tools used and the hash values
  of the evidence examined. ISO/IEC 27041:2015 gives guidance on assuring that investigative
  methods are suitable and adequate, and ISO/IEC 27042:2015 guidelines for the analysis and
  interpretation of digital evidence (both paywalled; not quoted).
* **AIRLOCK.** `run.json` records every tool's exact command line, version and file hash, every
  step's result, the clock check, and the models and prompts used. The session log records the
  whole session. A run can be replayed from its `run.json`.

## 6. Contraband and escalation

* **Practice.** If an examination finds material that is illegal to possess (child sexual abuse
  material above all), stop. Do not open, copy, move or share it. Preserve the device and report
  to law enforcement according to your policy and the law. In several countries handling such
  material outside a law-enforcement process is itself an offence.
* **Source.** Your organisation's incident policy and legal counsel. NIST SP 800-61r3, section
  3.2, RS.CO-02, recommendation R5 (page 31): "Notify law enforcement agencies and regulatory
  bodies of incidents based on criteria in the incident response plan and management approval."
* **AIRLOCK.** Pictures and video are screened before anything is kept or shown; flagged ones are
  deleted at once and never shown, and AIRLOCK never estimates anyone's age. `forensic-escalate`
  stops the analysis, freezes the copied files and records only the path, the finding ID and the
  hash. AIRLOCK offers it when a case hash list matches.

## 7. Reporting

* **Practice.** Report facts with their source, separate them from interpretation, state the
  limits of the examination, and keep the report to what the evidence shows.
* **Source.** NIST SP 800-86, section 3 (page 3-1): reporting may include describing the actions
  performed; section 3.4 (page 3-6): when an event has two or more plausible explanations, each
  is given due consideration. NIST IR 8354, chapter 5, page 52: three limitations of digital
  investigations; the AIRLOCK report quotes them word for word.
* **AIRLOCK.** The report fills its facts by code and cites finding IDs; AI-drafted paragraphs are
  labelled and checked against the findings they cite; the limitations section lists what the run
  could not show and every error. Account names are reported as names of accounts, never as the
  person who used them.

## Sources

* K. Kent, S. Chevalier, T. Grance and H. Dang, *Guide to Integrating Forensic Techniques into
  Incident Response*, NIST SP 800-86, National Institute of Standards and Technology, August
  2006. doi:10.6028/NIST.SP.800-86
* A. Nelson, S. Rekhi, M. Souppaya and K. Scarfone, *Incident Response Recommendations and
  Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*, NIST SP
  800-61r3, National Institute of Standards and Technology, April 2025 (supersedes SP 800-61r2,
  August 2012). doi:10.6028/NIST.SP.800-61r3
* J. R. Lyle, B. Guttman, J. M. Butler, K. Sauerwein, C. Reed and C. E. Lloyd, *Digital
  Investigation Techniques: A NIST Scientific Foundation Review*, NIST IR 8354, National
  Institute of Standards and Technology, November 2022. doi:10.6028/NIST.IR.8354
* D. Brezinski and T. Killalea, *Guidelines for Evidence Collection and Archiving*, RFC 3227
  (BCP 55), Internet Engineering Task Force, February 2002.
  https://www.rfc-editor.org/rfc/rfc3227
* Scientific Working Group on Digital Evidence (SWGDE), *Best Practices for Computer Forensic
  Acquisitions*, SWGDE 17-F-002-2.1, version 2.1, 5 August 2025.
  https://www.swgde.org/documents/published-complete-listing/17-f-002-2-1/
* SWGDE, *Best Practices for Computer Forensic Examinations*, SWGDE 18-F-001-2.0, version 2.0,
  28 July 2025. https://www.swgde.org/documents/published-complete-listing/18-f-001-2/
* SWGDE, *Considerations for Focused Collection of Digital Evidence*, SWGDE 14-F-003-2.0,
  version 2.0, 20 November 2025 (version 1.0, 2014, was titled *Focused Collection and
  Examination of Digital Evidence*).
  https://www.swgde.org/documents/published-complete-listing/14-f-003-2-0/
* ISO/IEC 27037:2012, *Information technology — Security techniques — Guidelines for
  identification, collection, acquisition and preservation of digital evidence*, ISO and IEC,
  2012. https://www.iso.org/standard/44381.html (paywalled; not quoted)
* ISO/IEC 27041:2015, *Information technology — Security techniques — Guidance on assuring
  suitability and adequacy of incident investigative method*, ISO and IEC, 2015.
  https://www.iso.org/standard/44405.html (paywalled; not quoted)
* ISO/IEC 27042:2015, *Information technology — Security techniques — Guidelines for the
  analysis and interpretation of digital evidence*, ISO and IEC, 2015.
  https://www.iso.org/standard/44406.html (paywalled; not quoted)

Check the current version of each before relying on it; this summary is not a substitute for the
documents, and it is not legal advice.
