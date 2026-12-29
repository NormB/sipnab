# Laws on capturing and recording calls

sipnab reads telephone calls off a network, and it can keep their audio. The
law regulates capturing or recording a call almost everywhere, and the rules
differ from place to place. This page lists, for each jurisdiction it covers,
the law that governs it, what the cited text requires, and where to read that
text. Whoever runs sipnab is responsible for determining that their capture is
lawful before they start it.

## What this page is, and what it is not

- **It is not legal advice.** It is a list of pointers to primary sources,
  and engineers wrote it. Ask a lawyer who practices in each place a party to
  your calls can be.
- **It is a reading of statute text only.** It does not cover case law,
  regulators' enforcement practice, contracts, or the law of evidence. A court
  can read a section more broadly or more narrowly than its words.
- **Laws change.** The review read each row on the date below. Open the source
  before you rely on a row.
- **It is not complete, and it grows.** A jurisdiction that is missing is not
  one without rules. A row appears only after someone has opened the primary
  source and read the provision, so coverage grows one verified source at a
  time. [Not covered here](#not-covered-here) names what the review looked
  for and did not verify. Later changes to this page add those as their
  sources become readable.
- **It does not say what is lawful.** Each row states what the cited text
  requires or prohibits, and no more.

Last reviewed: December 14, 2026.

The review checked every row that day against the publisher's own text.
[How the review read the sources](#how-the-review-read-the-sources) lists the rows that
came from an archived copy of the official page.

A second review on December 18, 2026 read these rows again on the
publisher's own site, and found each as stated:

- United States: 18 USC 2511(1)(a), (4)(a) and (2)(d); both FCC rows; the
  Connecticut, Florida, Illinois, Maryland, Massachusetts, Michigan, Montana,
  Nevada, New Hampshire, Pennsylvania, Washington and Delaware rows.
- Canada: the Office of the Privacy Commissioner row.
- United Kingdom: the Information Commissioner's Office row.
- European Union: ePrivacy Directive Article 5(1); the European Electronic
  Communications Code row; the EDPB guidelines; AI Act Articles 3(39) and
  5(1)(f); the Austrian and Danish rows.
- India: both rows.

The second review did not reach the other rows: their publishers refused it,
or it did not finish reading them. Those rows rest on the December 14 review.

## Questions to answer before you capture

Answer each of these for your own deployment. The tables below help with the
first four and cannot answer the rest.

- **Whose calls are they?** Your own, your customers', your employees', or a
  third party's whose traffic crosses your network.
- **Where is each party?** A call between two places can fall under the law of
  both. The stricter rule is the one to plan for.
- **Does the law need consent, and whose?** One party's, every party's, or
  none. How do you obtain and record it: in writing, by an announcement, by a
  tone?
- **Does the law need a notice?** Several texts require telling the parties
  before the recording starts, with its purpose and how long you keep it.
- **What is the purpose?** The texts treat fault finding, quality control,
  evidence of a transaction, fraud detection and training differently. A
  purpose that fits one exception does not fit the next.
- **How long do you keep the audio, and who can reach it?** Data-protection
  law limits both.
- **Are the people your employees?** Monitoring workers has its own rules and
  often its own consultation duties.
- **Is this troubleshooting, or lawful interception?** Interception for a
  government agency runs under a warrant or order and under duties placed on
  carriers. Nothing on this page covers that.
- **Does the audio carry payment-card or health data?** A card number or a
  security code spoken on a call, or a patient's details, bring the sector
  rules in.

## How to read the tables

- **Law and section** names the instrument and the provision. Outside the
  English-speaking countries a row starts with the country, gives the law an
  English name, and then cites it the way the original text does.
- **What the text requires** is one sentence or two, quoted or closely
  paraphrased from the source. Text in quotation marks is the source's own
  wording, or the official translation's.
- **Source** links the official publication of the text, or the regulator's
  own page.

"One party" means a person who takes part in the call records it or agrees to
it, and the text asks for no more. "All parties" means everyone on the call.

## United States

### Federal

| Law and section | What the text requires | Source |
|---|---|---|
| Wiretap Act, 18 USC 2511(1)(a) and (4)(a) | Whoever "intentionally intercepts" a wire, oral or electronic communication, except as the chapter provides, faces a fine, imprisonment for not more than five years, or both. | [govinfo.gov, 18 USC 2511](https://www.govinfo.gov/content/pkg/USCODE-2023-title18/html/USCODE-2023-title18-partI-chap119-sec2511.htm) |
| 18 USC 2511(2)(d) | It is not unlawful for a person not acting under color of law to intercept a communication "where such person is a party to the communication or where one of the parties to the communication has given prior consent", unless the interception is for the purpose of committing a criminal or tortious act. | [govinfo.gov, 18 USC 2511](https://www.govinfo.gov/content/pkg/USCODE-2023-title18/html/USCODE-2023-title18-partI-chap119-sec2511.htm) |
| 18 USC 2511(2)(a)(i) | An officer, employee or agent of a communication service provider may intercept in the normal course of employment while engaged in an activity that is a necessary incident to rendering the service or to protecting the provider's rights or property. A provider of wire communication service to the public may use service observing or random monitoring only for mechanical or service quality control checks. | [govinfo.gov, 18 USC 2511](https://www.govinfo.gov/content/pkg/USCODE-2023-title18/html/USCODE-2023-title18-partI-chap119-sec2511.htm) |
| FCC, "Modernizing Common Carrier Rules", 82 FR 48774 | The FCC rule on telephone companies recording calls, 47 CFR 64.501, is no longer in force. This order removed it, effective November 20, 2017. | [govinfo.gov, Federal Register of October 20, 2017](https://www.govinfo.gov/content/pkg/FR-2017-10-20/html/2017-22770.htm) |
| FCC consumer guide, "Recording Telephone Conversations" | "The FCC has no rules regarding recording of telephone conversations by individuals, but some state laws prohibit this practice." | [fcc.gov](https://www.fcc.gov/consumers/guides/recording-telephone-conversations) |

The federal text sets a one-party rule, and a state can ask for more.

### States whose statute asks for more than one party's consent

The review read these states' statutes, and each text asks for more than the
federal rule does. Read the section itself: several apply only to a "private"
or "confidential" communication, and several carry exceptions.

| Law and section | What the text requires | Source |
|---|---|---|
| California Penal Code section 632(a) and (c) | Recording a "confidential communication" carried on by telephone "without the consent of all parties" is an offense, and the penalty is a fine or imprisonment. A confidential communication is one carried on in circumstances that reasonably indicate a party wants it confined to the parties. | [leginfo.legislature.ca.gov](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=PEN&sectionNum=632) |
| Connecticut General Statutes section 52-570d(a) | No person may record "an oral private telephonic communication" unless all parties consent in writing or at the start of the recording, or the recording starts with a verbal notification, or an automatic tone repeats about every fifteen seconds. The section gives a civil action and lists exceptions. | [cga.ct.gov](https://www.cga.ct.gov/current/pub/chap_925.htm#sec_52-570d) |
| Florida Statutes section 934.03(1)(a) and (2)(d) | The section prohibits intentionally intercepting a wire, oral or electronic communication. It is lawful "when all of the parties to the communication have given prior consent". | [leg.state.fl.us](https://www.leg.state.fl.us/statutes/index.cfm?App_mode=Display_Statute&URL=0900-0999/0934/Sections/0934.03.html) |
| Illinois Criminal Code, 720 ILCS 5/14-2(a)(1) to (3) | A person commits eavesdropping by using an eavesdropping device "in a surreptitious manner" to overhear, transmit or record a private conversation, or by surreptitiously intercepting, recording or transcribing a private electronic communication, without the consent of all parties. | [ilga.gov](https://www.ilga.gov/Documents/legislation/ilcs/documents/072000050K14-2.htm) |
| Maryland Courts and Judicial Proceedings section 10-402(c)(3) | It is lawful to intercept "where the person is a party to the communication and where all of the parties to the communication have given prior consent", unless the purpose is a criminal or tortious act. | [mgaleg.maryland.gov](https://mgaleg.maryland.gov/mgawebsite/Laws/StatuteText?article=gcj&section=10-402&enactments=false) |
| Massachusetts General Laws ch. 272, section 99(B)(4) and (C)(1) | "Interception" means to secretly hear or secretly record a wire or oral communication by any person "other than a person given prior authority by all parties". Willfully committing one carries a fine or imprisonment. | [malegislature.gov](https://malegislature.gov/Laws/GeneralLaws/PartIV/TitleI/Chapter272/Section99) |
| Michigan Penal Code, MCL 750.539c | A person, present or not, who willfully uses any device to eavesdrop on a private conversation "without the consent of all parties thereto" is guilty of a felony. | [legislature.mi.gov](https://www.legislature.mi.gov/Laws/MCL?objectName=mcl-750-539c) |
| Montana Code Annotated section 45-8-213(1)(c) and (2)(a)(iii) | Recording a conversation with a hidden device "without the knowledge of all parties to the conversation" is an offense. It does not apply to "persons given warning of the transcription or recording". | [mca.legmt.gov](https://mca.legmt.gov/bills/mca/title_0450/chapter_0080/part_0020/section_0130/0450-0080-0020-0130.html) |
| Nevada Revised Statutes, NRS 200.620(1) | Intercepting a wire communication is unlawful unless one of the parties gave prior consent and an emergency makes a court order impractical. A court must then ratify the interception. | [leg.state.nv.us](https://www.leg.state.nv.us/nrs/nrs-200.html#NRS200Sec620) |
| New Hampshire Revised Statutes, RSA 570-A:2, I and I-a | Intercepting a telecommunication or oral communication "without the consent of all parties to the communication" is a class B felony. It is a misdemeanor when the person is a party or has one party's consent. | [gc.nh.gov](https://gc.nh.gov/rsa/html/LVIII/570-A/570-A-2.htm) |
| Oregon Revised Statutes, ORS 165.540(1)(a) and (1)(c) | A person may not obtain a telecommunication they do not take part in unless at least one participant consents. A person may not obtain a conversation unless someone specifically informs all the participants that the recording is taking place. | [oregonlegislature.gov](https://www.oregonlegislature.gov/bills_laws/ors/ors165.html) |
| Pennsylvania Consolidated Statutes, Title 18, section 5703(1) and section 5704(4) | Intentionally intercepting a wire, electronic or oral communication is a felony of the third degree. It is not unlawful "where all parties to the communication have given prior consent". | [legis.state.pa.us, section 5703](https://www.legis.state.pa.us/WU01/LI/LI/CT/HTM/18/00.057.003.000..HTM) and [section 5704](https://www.legis.state.pa.us/WU01/LI/LI/CT/HTM/18/00.057.004.000..HTM) |
| Revised Code of Washington, RCW 9.73.030(1)(a) and (3) | Intercepting or recording a private communication transmitted by telephone is unlawful "without first obtaining the consent of all the participants". One party obtains that consent by announcing the recording to all the others, when the recording includes the announcement. | [app.leg.wa.gov](https://app.leg.wa.gov/RCW/default.aspx?cite=9.73.030) |

### States read that follow the one-party rule

Two examples, not a list. The review read no other state.

| Law and section | What the text requires | Source |
|---|---|---|
| Delaware Code, Title 11, section 2402(c)(4) | It is lawful to intercept "where the person is a party to the communication or where one of the parties to the communication has given prior consent", unless the purpose is a criminal or tortious act. | [delcode.delaware.gov](https://delcode.delaware.gov/title11/c024/sc01/index.html) |
| New York Penal Law section 250.00(1) and section 250.05 | "Wiretapping" is the intentional overhearing or recording of a telephonic communication by a person other than a sender or receiver, "without the consent of either the sender or receiver". Eavesdropping is a class E felony. | [nysenate.gov](https://www.nysenate.gov/legislation/laws/PEN/250.00) |

## Canada

| Law and section | What the text requires | Source |
|---|---|---|
| Criminal Code, RSC 1985, c. C-46, s. 184(1) | Every person who, by means of a device, "knowingly intercepts a private communication" is guilty of an indictable offense, with imprisonment of up to five years, or of an offense punishable on summary conviction. | [laws-lois.justice.gc.ca, s. 184](https://laws-lois.justice.gc.ca/eng/acts/C-46/section-184.html) |
| Criminal Code, s. 184(2)(a) and s. 183.1 | The offense does not apply to a person who has the consent, "express or implied", of the originator or of the person intended to receive the communication. Where there is more than one of either, consent by any one of them is sufficient. | [s. 184](https://laws-lois.justice.gc.ca/eng/acts/C-46/section-184.html) and [s. 183.1](https://laws-lois.justice.gc.ca/eng/acts/C-46/section-183.1.html) |
| Criminal Code, s. 184(2)(c) and (e) | The offense does not apply to a communication service provider that intercepts as necessary to provide the service, for quality control checks, or to protect its rights or property. It does not apply to a person in control of a computer system who intercepts as reasonably necessary to manage its quality of service or to protect it. | [laws-lois.justice.gc.ca, s. 184](https://laws-lois.justice.gc.ca/eng/acts/C-46/section-184.html) |
| PIPEDA, SC 2000, c. 5, Schedule 1, clause 4.3 | The principle requires the knowledge and consent of the individual for the collection, use, or disclosure of personal information, "except where inappropriate". | [laws-lois.justice.gc.ca, PIPEDA](https://laws-lois.justice.gc.ca/eng/acts/P-8.6/FullText.html) |
| Office of the Privacy Commissioner, "Recording of Customer Telephone Calls" | An organization "must inform the customer that they are recording a call, clearly state the purpose of the recording and obtain consent". The guidance says a recording that involves voiceprints can need express consent. | [priv.gc.ca](https://www.priv.gc.ca/en/privacy-topics/surveillance/02_05_d_14) |

## United Kingdom

| Law and section | What the text requires | Source |
|---|---|---|
| Investigatory Powers Act 2016, s. 3(1) and (2) | A person commits an offense by intentionally intercepting a communication in the course of its transmission by a public or private telecommunication system, in the United Kingdom, without lawful authority. It is not an offense on a private system when the person has a right to control the system, or has the consent of someone who does. | [legislation.gov.uk, s. 3](https://www.legislation.gov.uk/ukpga/2016/25/section/3) |
| Investigatory Powers Act 2016, s. 44(1) | The Act authorizes an interception "if the sender and the intended recipient of the communication have each consented to its interception". | [legislation.gov.uk, s. 44](https://www.legislation.gov.uk/ukpga/2016/25/section/44) |
| Investigatory Powers Act 2016, s. 46 | The Act authorizes conduct that regulations under the section allow as a legitimate practice of monitoring or keeping a record of business communications. | [legislation.gov.uk, s. 46](https://www.legislation.gov.uk/ukpga/2016/25/section/46) |
| Investigatory Powers (Interception by Businesses etc. for Monitoring and Record-keeping Purposes) Regulations 2018, SI 2018/356, reg. 3 and reg. 4(1)(c) | The regulations authorize interception by, or with the express consent of, the system controller for the listed purposes. They include establishing facts, checking regulatory compliance, checking standards, detecting crime or unauthorized use, and the effective operation of the system. The authorization holds only if the controller has made all reasonable efforts to inform every person who may use the system that someone may intercept communications sent over it. | [legislation.gov.uk, reg. 3](https://www.legislation.gov.uk/uksi/2018/356/regulation/3) and [reg. 4](https://www.legislation.gov.uk/uksi/2018/356/regulation/4) |
| UK GDPR, Article 6(1), and the Data Protection Act 2018 | "Processing shall be lawful only if and to the extent that at least one" of the listed bases applies. A recording of an identifiable person's voice is personal data. | [legislation.gov.uk, UK GDPR](https://www.legislation.gov.uk/eur/2016/679/contents) and [Data Protection Act 2018](https://www.legislation.gov.uk/ukpga/2018/12/contents) |
| Information Commissioner's Office, monitoring workers guidance, "Can we monitor telephone calls?" | "It is not usually proportionate to monitor or record the content of calls in all cases." The guidance says an employer could monitor business calls where that is necessary to provide evidence of business transactions, or for training or quality control. | [ico.org.uk](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/employment/monitoring-workers/specific-data-protection-considerations-for-different-ways-or-methods-of-monitoring-workers/) |

## European Union

Union law sets the frame, and each member state's own criminal and
telecommunications law sets the offense. The first table holds the texts that
apply across the Union. The second holds the member states whose provision
the review read. The other member states are under
[Not covered here](#not-covered-here), each by name.

### Union-wide law

| Law and section | What the text requires | Source |
|---|---|---|
| ePrivacy Directive 2002/58/EC, Article 5(1) | Member States "shall prohibit listening, tapping, storage or other kinds of interception or surveillance of communications and the related traffic data by persons other than users, without the consent of the users concerned", except where the law authorizes it. | [eur-lex.europa.eu, Directive 2002/58/EC](https://eur-lex.europa.eu/eli/dir/2002/58/oj) |
| ePrivacy Directive 2002/58/EC, Article 5(2) and recital 23 | Article 5(1) does not affect a recording of communications that the law authorizes, made in the course of lawful business practice to provide evidence of a commercial transaction. The recital adds that someone should tell the parties, before the recording starts, about the recording, its purpose and how long it stays in storage. | [eur-lex.europa.eu, Directive 2002/58/EC](https://eur-lex.europa.eu/eli/dir/2002/58/oj) |
| ePrivacy Directive 2002/58/EC, Article 15(1) | A member state may restrict the rights and duties of Article 5 by law only where that is a necessary, appropriate and proportionate measure within a democratic society. The listed aims are national security, defense, public security, and the prevention, investigation, detection and prosecution of crime or of unauthorized use of the communication system. | [eur-lex.europa.eu, Directive 2002/58/EC](https://eur-lex.europa.eu/eli/dir/2002/58/oj) |
| European Electronic Communications Code, Directive (EU) 2018/1972, Article 2(4) and (5), and Article 125 | An "electronic communications service" includes an "interpersonal communications service", which enables direct interpersonal and interactive exchange of information over electronic communications networks between a finite number of persons. Article 125 reads references to the directives it repealed, which the ePrivacy Directive relies on for its definitions, as references to the Code. | [eur-lex.europa.eu, Directive (EU) 2018/1972](https://eur-lex.europa.eu/eli/dir/2018/1972/oj) |
| GDPR, Regulation (EU) 2016/679, Articles 6(1), 5(1)(e) and 13 | Processing personal data is lawful only if one of six listed bases applies. The controller keeps the data in a form that identifies people for no longer than the purpose needs. The controller gives the listed information, the purposes and the storage period among it, when it collects the data. | [eur-lex.europa.eu, Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj) |
| GDPR, Article 7(1) and (3) | Where processing rests on consent, the controller must be able to demonstrate that the person consented. The person may withdraw consent at any time, and withdrawing must be as easy as giving. | [eur-lex.europa.eu, Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj) |
| GDPR, Articles 9(1) and 4(14) | The regulation prohibits processing health data, and biometric data for the purpose of uniquely identifying a person, unless a condition of Article 9(2) applies. Explicit consent is one. | [eur-lex.europa.eu, Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj) |
| GDPR, Articles 15(1) and 17(1) | A person has the right to obtain from the controller confirmation that it processes their personal data, and access to that data. A person has the right to have the controller erase their data without undue delay where one of the listed grounds applies. | [eur-lex.europa.eu, Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj) |
| European Data Protection Board, Guidelines 02/2021 on virtual voice assistants, version 2.0, paragraphs 30 and 31 | "The EDPB recalls that voice data is inherently biometric personal data." A controller that learns it has accidentally collected audio should verify that it has a valid legal basis for each purpose, and otherwise delete the audio. | [edpb.europa.eu](https://www.edpb.europa.eu/system/files/documents/2021-07/edpb_guidelines_202102_on_vva_v2.0_adopted_en.pdf) |
| Artificial Intelligence Act, Regulation (EU) 2024/1689, Articles 3(39) and 5(1)(f) | An "emotion recognition system" is an AI system for identifying or inferring emotions or intentions of people from their biometric data. The regulation prohibits using AI systems to infer the emotions of a person "in the areas of workplace and education institutions", except for medical or safety reasons. | [eur-lex.europa.eu, Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/oj) |
| Artificial Intelligence Act, Articles 50(3) and 113 | Whoever deploys an emotion recognition system or a biometric categorization system must inform the people exposed to it that the system is operating. Article 113 applies the regulation from August 2, 2026, and Chapters I and II, which hold Article 5, from February 2, 2025. | [eur-lex.europa.eu, Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/oj) |

### Member states

| Law and section | What the text requires | Source |
|---|---|---|
| Austria: Criminal Code, `StGB § 119 Abs. 1` | Whoever uses a device attached to a telecommunications or computer system, intending to learn the content of a message sent over it and not meant for them, faces imprisonment of up to two years. The offense needs the injured person's authorization to prosecute. | [ris.bka.gv.at, section 119](https://www.ris.bka.gv.at/NormDokument.wxe?Abfrage=Bundesnormen&Gesetzesnummer=10002296&Paragraf=119) |
| Austria: Criminal Code, `StGB § 120 Abs. 1, 2 und 2a` | Whoever uses a sound recorder or a listening device to learn of another person's non-public statement that is not meant for them faces imprisonment of up to one year or a fine. So does whoever, without the speaker's agreement, gives a recording of a non-public statement to a third party it is not meant for. Recording a telecommunications message that is not meant for the recorder, with the same intent, carries up to three months or a fine. | [ris.bka.gv.at, section 120](https://www.ris.bka.gv.at/NormDokument.wxe?Abfrage=Bundesnormen&Gesetzesnummer=10002296&Paragraf=120) |
| Denmark: Criminal Code, `straffeloven § 263, stk. 2, nr. 2` | Whoever, without right and with a device, secretly listens to or records statements made in private, telephone conversations or other conversations between other people, or a closed meeting they take no part in, faces a fine or imprisonment of up to six months. | [retsinformation.dk, consolidation of December 15, 2026](https://www.retsinformation.dk/eli/lta/2026/1319) |
| Finland: Criminal Code (39/1889), chapter 24, section 5, `rikoslaki 24 luku 5 §` | A person who unlawfully listens to or records with a technical device talk in a place of domestic privacy that is not intended for their knowledge commits eavesdropping. So does one who does it secretly elsewhere, where the speaker has no reason to believe a third party is listening. The penalty is a fine or imprisonment for at most one year. | [finlex.fi, Ministry of Justice translation](https://www.finlex.fi/en/legislation/translations/1889/eng/39-001) |
| France: Penal Code, `Code pénal, article 226-1` | Capturing, recording or transmitting, without their author's consent, words spoken in private or in confidence, so as to intrude on another person's private life, carries one year of imprisonment and a fine of 45,000 euros. The article presumes consent when the act takes place in plain view of the people concerned and they do not object. | [legifrance.gouv.fr](https://www.legifrance.gouv.fr/codes/article_lc/LEGIARTI000049312755) |
| France: CNIL guidance on listening to and recording calls at the workplace, in French | An employer may not listen to or record calls permanently or systematically unless a legal text provides for it. The employer must inform employees and the people they speak to, and tell callers of their right to object. The employer keeps recordings for six months at most unless a text sets another period. | [cnil.fr](https://www.cnil.fr/fr/lecoute-et-lenregistrement-des-appels-sur-le-lieu-de-travail) |
| Germany: Criminal Code, `StGB § 201 Abs. 1 und 2` | Whoever, without authorization, "makes an audio recording of the privately spoken words of another", uses such a recording or makes it available to a third party, or listens in with a device, faces imprisonment of up to three years or a fine. | [gesetze-im-internet.de, section 201](https://www.gesetze-im-internet.de/stgb/__201.html) and the [official English translation](https://www.gesetze-im-internet.de/englisch_stgb/englisch_stgb.html) |
| Germany: `TDDDG § 3`, formerly the TTDSG | The secrecy of telecommunications covers the content of telecommunications and its circumstances. Providers and operators may not obtain knowledge of either beyond what providing the service, or protecting their technical systems, requires. | [gesetze-im-internet.de, TDDDG section 3](https://www.gesetze-im-internet.de/ttdsg/__3.html) |
| Hungary: Criminal Code, Act C of 2012, `Btk. 224. § (1) b)` | Whoever secretly obtains a message sent to another person over an electronic communications network, an information system included, commits a misdemeanor. The penalty is confinement, unless a more serious offense applies. | [njt.hu](https://njt.hu/jogszabaly/2012-100-00-00) |
| Ireland: Postal and Telecommunications Services Act 1983, s. 98(1) and (6), as revised | Intercepting telecommunications messages is an offense. "Intercept" means to listen to or record a message in the course of its transmission. It is not an interception where either the person who sends the message, or has it sent, or the person intended to receive it "has consented". | [revisedacts.lawreform.ie](https://revisedacts.lawreform.ie/eli/1983/act/24/section/98/revised/en/html) |
| Netherlands: Criminal Code, `Wetboek van Strafrecht, artikel 139c` | Whoever intentionally and unlawfully uses a technical device to tap or record data that is not intended for them, and that travels by telecommunication, faces imprisonment of up to two years or a fine. It does not apply to tapping by, or on the instruction of, the person entitled to the connection, except in a case of evident abuse. | [wetten.overheid.nl](https://wetten.overheid.nl/jci1.3:c:BWBR0001854&boek=Tweede&titeldeel=V&artikel=139c) |
| Poland: Criminal Code, `Kodeks karny, art. 267 § 1 i § 3` | Whoever, without authorization, gains access to information not intended for them by connecting to a telecommunications network faces a fine, restriction of liberty or imprisonment of up to two years. The same penalty applies to whoever installs or uses a listening device, or another device or software, to obtain information they have no right to. | [isap.sejm.gov.pl, consolidated text](https://isap.sejm.gov.pl/isap.nsf/download.xsp/WDU19970880553/U/D19970553Lj.pdf) |
| Portugal: Criminal Code, `Código Penal, artigo 194.º, n.º 2` | Whoever, without consent, intrudes into the content of a telecommunication or learns of it faces imprisonment of up to one year or a fine of up to 240 days. | [diariodarepublica.pt](https://diariodarepublica.pt/dr/legislacao-consolidada/decreto-lei/1995-34437675) |
| Portugal: Criminal Code, `Código Penal, artigo 199.º, n.º 1` | Whoever, without consent, records words that another person speaks and does not intend for the public, even words addressed to the person recording, faces the same penalty. So does whoever uses such a recording, or lets someone use it, even one lawfully made. | [diariodarepublica.pt](https://diariodarepublica.pt/dr/legislacao-consolidada/decreto-lei/1995-34437675) |
| Spain: Constitution, `Constitución Española, artículo 18.3` | The constitution guarantees the secrecy of communications, in particular postal, telegraphic and telephone communications, except by judicial decision. | [boe.es, constitution](https://www.boe.es/buscar/act.php?id=BOE-A-1978-31229#a18) |
| Spain: Criminal Code, `Código Penal, artículo 197.1` | Whoever, to discover another person's secrets or to breach their privacy, without their consent intercepts their telecommunications or uses devices to listen to, transmit or record sound, faces one to four years of imprisonment and a fine. | [boe.es, criminal code](https://www.boe.es/buscar/act.php?id=BOE-A-1995-25444#a197) |
| Sweden: Criminal Code, `brottsbalken 4 kap. 8 §` | Whoever unlawfully obtains access to a message that a postal or telecommunications company conveys, by post or in an electronic communications network, faces a fine or imprisonment of up to two years. | [riksdagen.se](https://www.riksdagen.se/sv/dokument-och-lagar/dokument/svensk-forfattningssamling/brottsbalk-1962700_sfs-1962-700/) |
| Sweden: Criminal Code, `brottsbalken 4 kap. 9 a §` | Whoever unlawfully and secretly, with a technical aid for reproducing sound, listens to or records speech in private or a conversation between other people, in which they take no part, faces a fine or imprisonment of up to two years. | [riksdagen.se](https://www.riksdagen.se/sv/dokument-och-lagar/dokument/svensk-forfattningssamling/brottsbalk-1962700_sfs-1962-700/) |

## Norway and Switzerland

Neither is a member state of the Union.

| Law and section | What the text requires | Source |
|---|---|---|
| Norway: Penal Code, `straffeloven § 205 bokstav a` | Whoever, without right and with a technical aid, secretly listens to or secretly records a telephone conversation or other communication between other people, or a closed meeting they take no part in, faces a fine or imprisonment of up to two years. | [lovdata.no](https://lovdata.no/lov/2005-05-20-28/%C2%A7205) |
| Switzerland: Criminal Code, `StGB Art. 179bis` | Any person who, "by using a listening device and without the permission of all those participating, listens in on a private conversation between other persons, or records such a conversation", is liable on complaint to a custodial sentence of up to three years or a monetary penalty. | [fedlex.admin.ch, English translation](https://www.fedlex.admin.ch/eli/cc/54/757_781_799/en) |
| Switzerland: Criminal Code, `StGB Art. 179ter` | Any person who, "as a participant in a private conversation, records the conversation on a recording device without the permission of the other participants", is liable on complaint to a custodial sentence of up to one year or a monetary penalty. | [fedlex.admin.ch, English translation](https://www.fedlex.admin.ch/eli/cc/54/757_781_799/en) |

The Swiss publisher states that its English text is a translation for
information and has no legal force.

## Australia

The Commonwealth Act governs a call while it passes over a telecommunications
system. Each state and territory has its own Act on listening devices, and
this table has a row for all eight.

| Law and section | What the text requires | Source |
|---|---|---|
| Commonwealth, Telecommunications (Interception and Access) Act 1979, s 7(1) and s 6(1) | A person shall not intercept a communication passing over a telecommunications system. Interception is "listening to or recording, by any means, such a communication in its passage over that telecommunications system without the knowledge of the person making the communication". | [legislation.gov.au](https://www.legislation.gov.au/C2004A02124/latest/text) |
| Commonwealth, Privacy Act 1988, Schedule 1, Australian Privacy Principles 3.3 and 5.1 | An entity the principles bind must not collect sensitive information about an individual unless the individual consents and the information is reasonably necessary for its functions, or a listed exception applies. At or before the time it collects personal information, or as soon as practicable after, it must take reasonable steps to notify the individual of the listed matters. | [oaic.gov.au](https://www.oaic.gov.au/privacy/australian-privacy-principles/read-the-australian-privacy-principles) |
| Australian Capital Territory, Listening Devices Act 1992, s 4(1) and (3) | A person must not use a listening device intending to record a private conversation, whether or not the person is a party. A party may record if each principal party consents. A party may also record if one principal party consents and considers the recording necessary to protect that party's lawful interests, or the recording is not for communicating to people who are not parties. | [legislation.act.gov.au](https://www.legislation.act.gov.au/a/1992-57/) |
| New South Wales, Surveillance Devices Act 2007, s 7(1) and (3) | Using a listening device to record a private conversation is an offense. A party may record if all principal parties consent. A party may also record if one principal party consents and the recording is reasonably necessary to protect that party's lawful interests, or is not for communicating to people who are not parties. | [legislation.nsw.gov.au](https://legislation.nsw.gov.au/view/html/inforce/current/act-2007-064#sec.7) |
| Northern Territory, Surveillance Devices Act 2007, s 11(1) | It is an offense to use a listening device to record a private conversation to which the person is not a party, knowing that the use is "without the express or implied consent of each party to the conversation". | [legislation.nt.gov.au](https://legislation.nt.gov.au/en/Legislation/SURVEILLANCE-DEVICES-ACT-2007) |
| Queensland, Invasion of Privacy Act 1971, s 43(1) and (2)(a) | Using a listening device to record a private conversation is an offense. It does not apply "where the person using the listening device is a party to the private conversation". | [legislation.qld.gov.au](https://www.legislation.qld.gov.au/view/html/inforce/current/act-1971-050#sec.43) |
| South Australia, Surveillance Devices Act 2016, s 4(1) and (2)(a) | A person must not use a listening device to record a private conversation, whether or not the person is a party. A party may record if all principal parties consent, or if it is reasonably necessary to protect that person's lawful interests. | [legislation.sa.gov.au](https://www.legislation.sa.gov.au/lz?path=%2FC%2FA%2FSURVEILLANCE%20DEVICES%20ACT%202016) |
| Tasmania, Listening Devices Act 1991, s 5(3) | A party may record a private conversation if all principal parties consent. A party may also record if one principal party consents and the recording is reasonably necessary to protect that party's lawful interests, or is not for communicating to people who are not parties. | [legislation.tas.gov.au](https://www.legislation.tas.gov.au/view/html/inforce/current/act-1991-021) |
| Victoria, Surveillance Devices Act 1999, s 6(1) | A person must not use a listening device to record a private conversation "to which the person is not a party, without the express or implied consent of each party to the conversation". | [legislation.vic.gov.au](https://www.legislation.vic.gov.au/in-force/acts/surveillance-devices-act-1999) |
| Western Australia, Surveillance Devices Act 1998, s 5(1) and (3) | A person shall not use a listening device to record a private conversation, whether or not the person is a party. The Act allows it where each principal party consents, or where one consents and it is reasonably necessary to protect that party's lawful interests. | [legislation.wa.gov.au](https://www.legislation.wa.gov.au/legislation/statutes.nsf/main_mrtitle_946_homepage.html) |

## New Zealand

| Law and section | What the text requires | Source |
|---|---|---|
| Crimes Act 1961, s 216B(1) and (2)(a) | Every one who "intentionally intercepts any private communication by means of an interception device" is liable to imprisonment for up to two years. It does not apply where the person intercepting "is a party to that private communication". | [legislation.govt.nz](https://www.legislation.govt.nz/act/public/1961/0043/latest/DLM329814.html) |

## Asia and the Middle East

One table, in alphabetical order. Several rows are data-protection law only,
because the review could not open that country's law on interception. Those
gaps are under [Not covered here](#not-covered-here).

| Law and section | What the text requires | Source |
|---|---|---|
| China: Personal Information Protection Law, Articles 13 and 14 | A handler may process personal information only in one of the listed cases, of which the individual's consent is the first. Consent must be voluntary and explicit, and the individual must give it fully informed. | [cac.gov.cn, in Chinese](https://www.cac.gov.cn/2021-08/20/c_1631050028355286.htm) |
| China: Personal Information Protection Law, Articles 28 and 29 | Sensitive personal information includes biometric information. Processing it needs the individual's separate consent. | [cac.gov.cn, in Chinese](https://www.cac.gov.cn/2021-08/20/c_1631050028355286.htm) |
| Hong Kong: Personal Data (Privacy) Ordinance, Cap. 486, Schedule 1, data protection principles 1(1), 2(2) and 3(1) | A data user collects personal data only for a lawful purpose directly related to one of its functions, and only data that is necessary, adequate and not excessive. It does not keep the data longer than necessary, and does not use it for a new purpose without the prescribed consent. | [elegislation.gov.hk](https://www.elegislation.gov.hk/hk/cap486!en.pdf) |
| India: Telecommunications Act, 2023 (No. 44 of 2023), s 20(2) | The government may, on the listed grounds and by an order with reasons recorded in writing, direct the interception or detention of messages. | [egazette.gov.in](https://egazette.gov.in/WriteReadData/2023/250880.pdf) |
| India: Telecommunications Act, 2023, s 42(2)(b) | Whoever "intercepts a message unlawfully" faces imprisonment of up to three years, a fine of up to two crore rupees, or both. | [egazette.gov.in](https://egazette.gov.in/WriteReadData/2023/250880.pdf) |
| Indonesia: Law 27 of 2022 on personal data protection, `Pasal 4 ayat (2)` and `Pasal 20` | Specific personal data includes health data and biometric data. A controller must have a basis for processing, of which the person's consent is the first. | [peraturan.bpk.go.id, in Indonesian](https://peraturan.bpk.go.id/Download/224884/UU%20Nomor%2027%20Tahun%202022.pdf) |
| Japan: Telecommunications Business Act (Act No. 86 of 1984), Article 4 | No one may violate the secrecy of communications that a telecommunications carrier is handling. | [laws.e-gov.go.jp, in Japanese](https://laws.e-gov.go.jp/law/359AC0000000086) |
| Japan: Act on the Protection of Personal Information (Act No. 57 of 2003), Articles 20 and 21 | A business handling personal information "must not acquire personal information by deception or other wrongful means". It must notify the person of the purpose of use, or disclose it to the public. | [ppc.go.jp](https://www.ppc.go.jp/en/legal/) |
| Malaysia: Communications and Multimedia Act 1998 (Act 588), s 234(1) | A person who, without lawful authority under the Act or any other written law, intercepts any communications, or attempts to, or procures another person to, commits an offense. So does one who discloses or uses the contents, knowing where they came from. | [mcmc.gov.my](https://www.mcmc.gov.my/skmmgovmy/media/General/pdf/Act588bi_3.pdf) |
| Malaysia: Personal Data Protection Act 2010 (Act 709), s 6 and s 10, the Commissioner's 2022 text | A data user shall not process personal data about a person unless the person has consented, with listed exceptions. It shall not keep the data longer than the purpose needs. | [pdp.gov.my](https://www.pdp.gov.my/wp-content/uploads/2024/07/UNDANG-UNDANG-MALAYSIA_AKTA_PERLINDUNGAN_DATA_PERIBADI_2010_709_MALAY_AND-ENG_V2022.pdf) |
| Philippines: Data Privacy Act of 2012, Republic Act No. 10173, sections 3(b), 12 and 13 | The Act permits processing personal information only if no law prohibits it and at least one listed condition exists, of which the data subject's consent is the first. Written, electronic or recorded means must evidence consent. The Act prohibits processing sensitive personal information except in the listed cases. | [privacy.gov.ph](https://privacy.gov.ph/data-privacy-act/) |
| Saudi Arabia: Personal Data Protection Law, Article 5 | Except in the cases the law states, nobody may process personal data, or change the purpose of processing, without the consent of the data subject. The data subject may withdraw consent at any time. | [sdaia.gov.sa, English text](https://sdaia.gov.sa/en/SDAIA/about/Documents/Personal%20Data%20English%20V2-23April2023-%20Reviewed-.pdf) |
| Singapore: Personal Data Protection Act 2012, s 13 | An organization must not collect, use or disclose personal data about an individual unless the individual gives consent, or the Act deems it, or the Act or another written law requires or authorizes the collection without consent. | [sso.agc.gov.sg](https://sso.agc.gov.sg/Act/PDPA2012) |
| South Korea: Personal Information Protection Act, Articles 15(1) and 21(1), as amended by Act No. 19234 | A controller may collect personal information in the listed cases, of which the person's consent is the first. It must destroy the information without delay when it becomes unnecessary, unless another statute requires keeping it. | [elaw.klri.re.kr, English translation](https://elaw.klri.re.kr/eng_service/lawView.do?hseq=62389&lang=ENG) |
| Sri Lanka: Personal Data Protection Act, No. 9 of 2022, s 5 and Schedule I | Processing personal data is lawful if the controller complies with a condition in Schedule I, of which the data subject's consent is the first. Special categories of personal data need a condition in Schedule II. | [parliament.lk](https://www.parliament.lk/uploads/acts/gbills/english/6242.pdf) |
| Taiwan: Communication Security and Surveillance Act, Articles 24 and 29 | Illegally monitoring other people's communications carries imprisonment of up to five years. Article 29 exempts a person who is one of the parties, or who has the consent of one of the parties, when the conduct is not for an illegal purpose. | [law.moj.gov.tw, English text](https://law.moj.gov.tw/ENG/LawClass/LawAll.aspx?pcode=K0060044) |
| Taiwan: Personal Data Protection Act, Articles 8 and 19 | An agency must tell the person the listed information, its name and the purpose among it, when it collects personal data. A non-government agency needs a specific purpose and one of the listed bases, such as a law, a contract or the person's consent. | [law.moj.gov.tw, English text](https://law.moj.gov.tw/ENG/LawClass/LawAll.aspx?pcode=I0050021) |
| Thailand: Personal Data Protection Act B.E. 2562 (2019), sections 19, 23 and 26 | A controller needs consent before or at the time of collection unless the law permits otherwise, and must inform the person of the listed details. Sensitive data, which includes health and biometric data, needs explicit consent, with exceptions. | [mdes.go.th, unofficial translation](https://www.mdes.go.th/law/detail/3577-Personal-Data-Protection-Act-B-E--2562--2019-) |
| Turkey: Criminal Code, Law No. 5237, `TCK madde 132/1` | Whoever violates the confidentiality of communication between people faces one to three years of imprisonment. The penalty rises when the violation takes the form of recording the content. | [mevzuat.gov.tr, in Turkish](https://www.mevzuat.gov.tr/mevzuatmetin/1.5.5237.pdf) |
| Turkey: Criminal Code, `TCK madde 133/1 ve 133/2` | Whoever listens with a device to a non-public conversation between people, or records it, without the consent of any of the parties, faces two to five years of imprisonment. Whoever records a non-public conversation they take part in, without the consent of the other speakers, faces six months to two years or a judicial fine. | [mevzuat.gov.tr, in Turkish](https://www.mevzuat.gov.tr/mevzuatmetin/1.5.5237.pdf) |
| Turkey: Personal Data Protection Law, Law No. 6698, Articles 5 and 6(1) | Nobody may process personal data "without explicit consent of the data subject", except where a condition in Article 5(2) applies. Biometric data is a special category of personal data. | [kvkk.gov.tr, English text](https://www.kvkk.gov.tr/Icerik/6649/Personal-Data-Protection-Law) |
| Vietnam: Law on Personal Data Protection, 91/2025/QH15, `Điều 4` and `Điều 9` | A person has the rights to know about the processing, to consent and to withdraw consent, and to view, correct and request deletion of their data. Consent is valid only if it is voluntary and informed. The law is in force from January 1, 2026. | [congbaocdn.chinhphu.vn, in Vietnamese](https://congbaocdn.chinhphu.vn/CongBaoCP/VanBan/2025/6/45578/57730-1-2025971-97291-2025-qh15.pdf) |

Notes on these rows:

- **India.** Section 1(3) brings the Act into force on dates the government
  notifies, which can differ by section. This page did not check which
  sections are in force.
- **Japan.** The review read Article 4 in Japanese, and read no text on a
  party recording their own call.
- **Original language.** The review read the Chinese, Indonesian and
  Vietnamese rows, and the Turkish criminal-code rows, in the original
  language.
- **Translations.** The Saudi, Taiwanese and Turkish data-protection rows come
  from the English text that the country's own authority publishes. The South
  Korean row comes from the Korea Legislation Research Institute's
  translation, and the Thai row from an unofficial translation on the
  ministry's site.
- **Malaysia.** The review did not read amendments to the Personal Data
  Protection Act made after the 2022 text.

## Brazil

| Law and section | What the text requires | Source |
|---|---|---|
| Lei nº 9.296/1996, art. 1 and art. 10 | Intercepting telephone communications for evidence in a criminal case depends on an order of the competent judge. Intercepting telephone or computer communications without judicial authorization, or for purposes the law does not authorize, is a crime that carries two to four years of imprisonment and a fine. | [planalto.gov.br, Lei 9.296](https://www.planalto.gov.br/ccivil_03/leis/l9296.htm) |
| LGPD, Lei nº 13.709/2018, art. 7 and art. 11 | A controller may process personal data only in the listed cases, of which consent is one. It may process sensitive personal data, which includes health and biometric data, only in the narrower cases of art. 11. | [planalto.gov.br, Lei 13.709](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm) |

## South Africa

| Law and section | What the text requires | Source |
|---|---|---|
| RICA, Act 70 of 2002, s 2 | Subject to the Act, "no person may intentionally intercept or attempt to intercept" any communication in the course of its occurrence or transmission. | [justice.gov.za, Act 70 of 2002](https://www.justice.gov.za/legislation/acts/2002-070.pdf) |
| RICA, s 4(1) and s 5(1) | A person other than a law enforcement officer may intercept a communication if they are a party to it. Any such person may intercept "if one of the parties to the communication has given prior consent in writing". Neither applies to an interception for the purposes of committing an offense. | [justice.gov.za, Act 70 of 2002](https://www.justice.gov.za/legislation/acts/2002-070.pdf) |
| RICA, s 6 | A business may intercept indirect communications on its own telecommunication system, with the system controller's consent, to monitor or keep a record of them for the listed purposes. The system controller must have "made all reasonable efforts to inform in advance" a person who intends to use the system, or must have that person's consent. | [justice.gov.za, Act 70 of 2002](https://www.justice.gov.za/legislation/acts/2002-070.pdf) |
| POPIA, Act 4 of 2013, s 1, s 11 and s 26 | A responsible party may process personal information only on a listed ground, of which consent is one. It may not process health or biometric information unless an authorization in the Act applies, and the definition of biometrics names voice recognition. | [justice.gov.za, Act 4 of 2013](https://www.justice.gov.za/legislation/acts/2013-004.pdf) |

## Rules for particular sectors

These reach call audio because of what the callers say or who is calling.
Some of them require a recording.

| Rule | What the text requires | Source |
|---|---|---|
| PCI Security Standards Council, "Protecting Telephone-Based Payment Card Data", version 3.0, November 2018 | An entity must not store sensitive authentication data after authorization, "even if encrypted". That data includes the card security code. The supplement is guidance to PCI DSS, a contractual industry standard, and says PCI DSS does not supersede law. | [pcisecuritystandards.org](https://www.pcisecuritystandards.org/documents/Protecting_Telephone_Based_Payment_Card_Data_v3-0_nov_2018.pdf) |
| United States, HIPAA Privacy Rule, 45 CFR 164.502(a) | "A covered entity or business associate may not use or disclose protected health information, except as permitted or required" by the rule. | [ecfr.gov, 45 CFR 164.502](https://www.ecfr.gov/current/title-45/section-164.502) |
| European Union, MiFID II, Directive 2014/65/EU, Article 16(7) | Investment firms record telephone conversations that relate to client orders and to dealing on own account, notify clients that they record the calls, and keep the records for five years, or up to seven when the competent authority asks. | [eur-lex.europa.eu, Directive 2014/65/EU](https://eur-lex.europa.eu/eli/dir/2014/65/oj) |
| United Kingdom, FCA Handbook, SYSC 10A.1.6R and 10A.1.14R | "A firm must take all reasonable steps to record telephone conversations" that relate to the listed activities in financial instruments. The firm keeps the records for five years, or up to seven when the FCA asks. | [handbook.fca.org.uk](https://handbook.fca.org.uk/handbook/sysc10a/sysc10as1) |
| United States, Telephone Consumer Protection Act, 47 USC 227(b)(1)(A) | The section restricts making calls with an automatic telephone dialing system, or an artificial or prerecorded voice, without "the prior express consent of the called party". It has no rule on recording a call. | [govinfo.gov, 47 USC 227](https://www.govinfo.gov/content/pkg/USCODE-2023-title47/html/USCODE-2023-title47-chap5-subchapII-partI-sec227.htm) |
| California Consumer Privacy Act, Cal. Civ. Code section 1798.140(c) | "Biometric information" includes voice recordings that can yield an identifier template, such as a voiceprint. | [cppa.ca.gov](https://cppa.ca.gov/regulations/pdf/ccpa_statute.pdf) |
| Illinois Biometric Information Privacy Act, 740 ILCS 14/10 and 14/15 | A voiceprint is a biometric identifier. A private entity needs a written, public retention and destruction policy, and written notice and a written release before it collects one. | [ilga.gov](https://www.ilga.gov/Legislation/ILCS/Articles?ActID=3004&ChapterID=57) |

## Not covered here

The review verified nothing below against a primary source, so the page
states nothing about it. Each still has rules. A later change adds an entry
to the tables once someone has read its source.

**The review tried these, and the official source gave no readable text:**

- **Italy.** Criminal code, articles 617 and following: the official sites
  served a page without the article text.
- **Belgium.** Criminal code, article 314bis: the official site rejected the
  request.
- **Czechia.** Criminal code, section 182: the official site closed the
  connection.
- **Luxembourg.** Criminal code and the law on the secrecy of
  telecommunications: the official site served a page without the text.
- **Romania.** Criminal code, article 302: the official site closed the
  connection.
- **Greece.** Criminal code, article 370A: the review did not reach an
  official consolidated text.
- **Hong Kong.** The Interception of Communications and Surveillance
  Ordinance, Cap. 589: the official site served a page without the text.
- **South Korea.** The Protection of Communications Secrets Act: the official
  site served a search page without the text.
- **Philippines.** The Anti-Wire Tapping Act, Republic Act No. 4200: the
  official gazette refused the request.
- **Indonesia.** Law 11 of 2008 on electronic information and transactions,
  article 31: the official site refused the request.
- **United Arab Emirates.** Federal Decree-Law 34 of 2021 and Federal
  Decree-Law 45 of 2021: the official site refused the request.
- **Israel.** The Wiretap Law, 5739-1979: the official site refused the
  request.

**The review did not read these:**

- **Every United States state not named in the tables.** The page gives no
  count of "one-party states", because the review did not read the other
  statutes.
- **Case law everywhere.** Examples are how a state's courts read its statute
  for a person who takes part in the call, and which state's law governs a call
  between two states.
- **The other member states of the European Union:** Bulgaria, Croatia,
  Cyprus, Estonia, Latvia, Lithuania, Malta, Slovakia and Slovenia.
- **Iceland and Liechtenstein**, and the instrument that applies the Union's
  data-protection rules in the European Economic Area.
- **France.** Penal code, article 226-15, and the postal and electronic
  communications code, article L. 32-3.
- **Finland.** Criminal code, chapter 38, section 3, on message interception.
  The translation the review read dates from December 2022, and the review
  did not compare it with the current Finnish text.
- **Switzerland.** The Federal Act on Data Protection.
- **China.** Criminal law, articles 253-1 and 284.
- **Japan.** The constitution's Article 21 and the criminal law on
  wiretapping.
- **India.** The Indian Telegraph Act, 1885, the Information Technology Act,
  2000, section 69, the Digital Personal Data Protection Act, 2023, and which
  sections of the Telecommunications Act, 2023 are in force.
- **Singapore.** Criminal law on interception.
- **Taiwan.** Criminal code, article 315-1.
- **Thailand and Vietnam.** Their law on interception.
- **Pakistan and Bangladesh.**
- **Every country not named on this page**, Mexico and the rest of Latin
  America, Africa and the Middle East among them.
- **Lawful interception duties on carriers**, such as CALEA in the United
  States and the national rules that follow the ETSI standards.
- **Privacy laws of the United States other than the rows in the tables**,
  including the other states' privacy and biometric laws, 42 CFR Part 2 and
  the Gramm-Leach-Bliley Act.
- **Employment and works-council law**, beyond the two regulators' pages in
  the tables.

## How the review read the sources

The review read most sources directly from the publisher's site on the review
date. Some official sites refuse requests that do not come from a browser. For
those, the review read the Internet Archive's copy of the official page, and
the capture date is the date of the text:

| Source | Capture read |
|---|---|
| California Penal Code section 632 | October 4, 2026 |
| Illinois, 720 ILCS 5/14-2 | October 19, 2026 |
| New York Penal Law section 250.00 and section 250.05 | December 10, 2026 and November 26, 2026 |
| Canada, Criminal Code s. 184 and s. 183.1 | November 27, 2026 and June 17, 2026 |
| Canada, PIPEDA | December 9, 2026 |
| France, penal code article 226-1 | December 8, 2025, the version in force since March 23, 2024 |
| New South Wales, Surveillance Devices Act 2007 | March 12, 2026 |
| Australian Capital Territory, Listening Devices Act 1992 | February 13, 2026, republication 10, effective February 11, 2022 |
| New Zealand, Crimes Act 1961 s 216B | November 20, 2025 |

Others came from the publisher's own data rather than its web page, or
through a text rendering of the official page:

- the Netherlands article from the official XML of the code, valid from
  July 1, 2026,
- Japan's Article 4 from the e-Gov law API,
- the Electronic Code of Federal Regulations record that the FCC removed
  47 CFR 64.501 on November 20, 2017,
- the Union texts, and the Danish, Hungarian, Portuguese and Swiss codes, the
  Philippine Act and the Australian Privacy Principles, through a reader
  service that fetched the official page,
- the Finnish, Polish, Malaysian, Saudi, Sri Lankan and Turkish texts from
  the PDF file the official site publishes.

## What sipnab does about it, and what it does not

sipnab observes calls. It reads a copy of the traffic, and it is not a party to
any call.

**What it does not do:**

- It has no consent mechanism. It asks no party for consent and records none.
  An exported vCon carries no claim that anybody consented
  ([Export one observed call as a vCon](vcon.md)).
- It plays no announcement and no tone. A notice to the parties has to come
  from the system that carries the call.
- It does not know where a party is, so it cannot pick the rule that applies.
- It applies no retention period to the vCon containers and audio files it
  writes. They stay until you delete them
  ([What it guarantees, and what it does not](vcon-deliver.md#what-it-guarantees-and-what-it-does-not)).

**What it gives you to work with:**

- **A notice when it runs.** A run that keeps, writes, decrypts or forwards
  call audio or call content prints a notice on stderr, once for each user,
  that names this page
  ([The recording-law notice](cli-reference.md#the-recording-law-notice)).
  Acknowledging the notice stops it. It does not make a capture lawful.
- **sipnab keeps audio only on request.** A run without the terminal UI keeps no
  call audio unless `--retain-audio`, `--export-audio` or a vCon rule asks for
  it. The terminal UI holds the audio of the calls it shows in memory
  ([Audio retention budget](config-reference.md#audio-retention-budget)).
- **Redaction.** `--redact` replaces identities, addresses, hostnames and free
  text in an exported vCon with references, and deletes message bodies and audio
  ([the `--redact` flags](cli-reference.md#output),
  [What redaction keeps](vcon.md#what-redaction-keeps)). The times of the call stay.
- **Stopping on request.** A running capture can stop writing call content and
  start again without a restart
  ([Stop writing call content partway through a run](vcon-deliver.md#stop-writing-call-content-partway-through-a-run)).
- **Encryption at rest.** A vCon rule can encrypt each container to a
  recipient's certificate
  ([Encrypt what a rule writes](vcon-sign-encrypt.md#encrypt-what-a-rule-writes)).
- **Access control.** The REST API and the MCP server take bearer tokens with
  scopes ([Use a token](auth.md#use-a-token)) and client certificates
  ([Require client certificates](mtls.md)).
- **Confinement.** sipnab can drop root and bound the files and system calls
  it may use ([Capture with the least privilege](least-privilege.md),
  [Turn on the file sandbox and the system-call filter](confine.md)).

None of these makes a capture lawful. They help you keep to a rule once you
know which rule applies.
