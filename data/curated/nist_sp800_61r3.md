title: NIST SP 800-61 Rev. 3
source_url: https://csrc.nist.gov/pubs/sp/800/61/r3/final
source_type: nist
retrieved: 2026-10-30
version: Rev. 3
---
## 2.2. Incident Response Roles and Responsibilities
In the past, incident response activities were performed almost exclusively by incident handlers
from the organization’s own incident response team. Today, while incident handlers are still
critically important, most organizations increasingly recognize that the success of their incident
response efforts depend on the participation of many internal and external parties who hold a
wide variety of roles and responsibilities and may be spread around the world. Roles and
responsibilities will differ for each organization and may also differ within an organization based
on the nature of a particular incident.

[[PAGE:15;PRINTED:7]]
Examples of incident response roles and responsibilities include the following:
• Leadership. The organization’s leadership team oversees incident response, allocates
funding, and may have decision-making authority on high-impact response actions, such
as shutting down or rebuilding critical services.
• Incident handlers. Incident handlers verify that an incident has occurred, collect and
analyze data and evidence, prioritize incident response activities, and act appropriately
to limit damage, find root causes, and restore operations. Incident handlers also often
provide input to others on mitigating cybersecurity issues and improving resiliency. An
organization’s incident handlers might be:
On staff (e.g., an incident response team),
o
On contract (e.g., outsourcing a security operations center [SOC] to a managed
o
security services provider [MSSP] or leveraging a cloud service provider’s
incident response team when an incident occurs within that provider’s cloud),
and/or
Available when needed (e.g., from a parent organization, a cybersecurity services
o
provider, a business partner, or a law enforcement agency).
Many organizations may use more than one of these approaches, such as internally
performing basic incident response and engaging third-party resources for assistance
with certain incidents. Larger organizations may have multiple incident response teams,
with each team responsible for a particular logical or physical segment of the
organization. When this model is employed, the teams should be part of a single
coordinated entity (e.g., a federation) to ensure that incident response processes,
procedures, and training are consistent across the organization and that information is
shared among teams.
• Technology professionals. Cybersecurity, privacy, system, network, cloud, and other
technology architects, engineers, and administrators, as well as software developers,
may be involved in incident response and recovery efforts.
• Legal. Legal experts can review incident response plans, policies, and procedures to
ensure compliance with applicable laws and regulations, including the right to privacy.
Legal experts can also review contracts with technology suppliers and other third parties
when there are incident response implications. In addition, incident responders can seek
guidance from their organization’s legal department if a particular incident may have
legal ramifications, such as the prosecution of a suspect, lawsuits, or situations that
require a memorandum of understanding (MOU) or other binding agreement.
• Public affairs and media relations. Depending on the nature and impact of an incident,
it may be necessary to inform the media and, by extension, the public. Sometimes, the
media learns of incidents through alternate sources (i.e., not through public affairs
personnel). Having a media engagement strategy in place can greatly aid in this
situation.

[[PAGE:16;PRINTED:8]]
• Human resources. Certain human resources practices should consider cybersecurity risk
management, including pre-employment screening and employee onboarding,
offboarding, and position changes. Human resources may also be involved if an
employee is suspected of intentionally causing an incident.
• Physical security and facilities management. Some computer security incidents occur
through physical security breaches or involve coordinated logical and physical attacks.
The incident response team may also need access to facilities during incident handling
(e.g., to access a compromised workstation in a locked office).
• Asset owners. Asset owners (e.g., system owners, data owners, and business process
owners) may have valuable insights on response and recovery priorities for their
affected assets. They also need to be kept up to date on the status of response and
recovery efforts.
Third parties may be under contract with an organization to help perform incident response
activities. Some third parties may fill a primary role (e.g., an MSSP performing incident
detection, response, and recovery activities), while other parties (e.g., cloud service providers
[CSPs] and internet service providers [ISPs]) may be involved in certain incident response
activities for particular types of incidents. This is a shared responsibility model in which the
organization transfers some of its responsibilities to a provider. These responsibilities should be
clearly defined in a contract, and the incident response team should be aware of the division of
responsibilities, including information flows, coordination, and authority to act on behalf of the
organization. This also includes restrictions on what the service provider can do, such as sharing
sanitized incident information with other customers or making and implementing operational
decisions (e.g., immediately deactivating certain services to contain an incident).
A service provider may detect malicious activity sooner than individual organizations would
because it can correlate events across its customers. In some situations, a service provider
might be able to use knowledge of an incident with one customer to proactively prevent similar
incidents with its other customers. Service providers often have privileged access to
organizational systems and may also have access to sensitive organizational data. Accordingly,
the risk of malicious insiders or the service provider being compromised should be considered
and addressed. Non-disclosure agreements (NDAs) and contracting clauses are options for
deterring the unauthorized disclosure of sensitive data.

## 3.1. Preparation and Lessons Learned
Table 2 contains the first part of the Community Profile: Preparation and Lessons Learned,
which both support the Incident Response part of the Community Profile defined in Table 3.
Note: Most of the CSF elements in this part of the Profile are not
specific to executing incident response activities, so they have lower
priorities with respect to incident response and do not contain
recommendations or considerations. This does not imply that they are
unnecessary for organizations to achieve, but rather that they are
outside of the direct scope of responding to incidents.
Table 2. CSF 2.0 Community Profile part 1: Preparation and Lessons Learned

Extracted table 1 (page 19):

Row 1: CSF Element: GV (Govern) | CSF Element Description: The organization’s cybersecurity risk management strategy, expectations, and policy are established, communicated, and monitored | Priority: Low

Row 2: CSF Element: GV.OC (Organizational Context) | CSF Element Description: The circumstances — mission, stakeholder expectations, dependencies, and legal, regulatory, and contractual requirements — surrounding the organization’s cybersecurity risk management decisions are understood | Priority: Low

Row 3: CSF Element: GV.OC-01 | CSF Element Description: The organizational mission is understood and informs cybersecurity risk management | Priority: Low

Row 4: CSF Element: GV.OC-02 | CSF Element Description: Internal and external stakeholders are understood, and their needs and expectations regarding cybersecurity risk management are understood and considered | Priority: Low

Row 5: CSF Element: GV.OC-03 | CSF Element Description: Legal, regulatory, and contractual requirements | Priority: Medium | Recommendations, Considerations, Notes: R1: Cybersecurity requirements should include all requirements related to incident

contractual requirements include all requirements related to incident

[[PAGE:20;PRINTED:12]]

Extracted table 1 (page 20):

Row 1: CSF Element: Continuation from previous page (before page 20) | CSF Element Description: regarding cybersecurity — including privacy and civil liberties obligations — are understood and managed | Recommendations, Considerations, Notes: notifications, data breach reporting, and other aspects of incident response.

Row 2: CSF Element: GV.OC-04 | CSF Element Description: Critical objectives, capabilities, and services that external stakeholders depend on or expect from the organization are understood and communicated | Priority: Medium | Recommendations, Considerations, Notes: N1: Understanding critical external dependencies on the organization’s operations can aid in prioritizing response and recovery efforts.

Row 3: CSF Element: GV.OC-05 | CSF Element Description: Outcomes, capabilities, and services that the organization depends on are understood and communicated | Priority: Medium | Recommendations, Considerations, Notes: N1: Understanding critical dependencies on external resources (e.g., cloud-based hosting providers and managed service providers) can aid in prioritizing response and recovery efforts.

Row 4: CSF Element: GV.RM (Risk Management Strategy) | CSF Element Description: The organization’s priorities, constraints, risk tolerance and appetite statements, and assumptions are established, communicated, and used to support operational risk decisions | Priority: Low

Row 5: CSF Element: GV.RM-01 | CSF Element Description: Risk management objectives are established and agreed to by organizational stakeholders | Priority: Low

Row 6: CSF Element: GV.RM-02 | CSF Element Description: Risk appetite and risk tolerance statements are established, communicated, and maintained | Priority: Low

Row 7: CSF Element: GV.RM-03 | CSF Element Description: Cybersecurity risk management activities and outcomes are included in enterprise risk management processes | Priority: Medium | Recommendations, Considerations, Notes: R1: Have processes in place so that incident-related decision-making will be informed by other types of risks that the organization faces (e.g., privacy, operational, safety, reputational, AI) and not just cybersecurity risks in isolation.

Row 8: CSF Element: GV.RM-04 | CSF Element Description: Strategic direction that describes appropriate risk response options is established and communicated | Priority: Low

Row 9: CSF Element: GV.RM-05 | CSF Element Description: Lines of communication across the organization are established for cybersecurity risks, including risks from suppliers and other third parties | Priority: Low

Row 10: CSF Element: GV.RM-06 | CSF Element Description: A standardized method for calculating, documenting, categorizing, and prioritizing cybersecurity risks is established and communicated | Priority: Medium | Recommendations, Considerations, Notes: N1: Having a standardized method for calculating cybersecurity risks can aid in prioritizing response and recovery efforts and in comparing the estimated and actual impacts of incidents. N2: Such a method can also be used to establish criteria and inform decision

[[PAGE:21;PRINTED:13]]

Extracted table 1 (page 21):

Row 1: CSF Element: Continuation from previous page (before page 21) | Recommendations, Considerations, Notes: making on when to escalate or elevate incident response activities.

Row 2: CSF Element: GV.RM-07 | CSF Element Description: Strategic opportunities (i.e., positive risks) are characterized and are included in organizational cybersecurity risk discussions | Priority: Low

Row 3: CSF Element: GV.RR (Roles, Responsibilities, and Authorities) | CSF Element Description: Cybersecurity roles, responsibilities, and authorities to foster accountability, performance assessment, and continuous improvement are established and communicated | Priority: Medium | Recommendations, Considerations, Notes: R1: Cybersecurity roles, responsibilities, and authorities should include incident response.

Row 4: CSF Element: GV.RR-01 | CSF Element Description: Organizational leadership is responsible and accountable for cybersecurity risk and fosters a culture that is risk-aware, ethical, and continually improving | Priority: Medium | Recommendations, Considerations, Notes: R1: See the recommendation for GV.RR.

Row 5: CSF Element: GV.RR-02 | CSF Element Description: Roles, responsibilities, and authorities related to cybersecurity risk management are established, communicated, understood, and enforced | Priority: Medium | Recommendations, Considerations, Notes: N1: Roles and responsibilities that involve cybersecurity incident response typically exist throughout an organization and often include third parties (e.g., those under contract) to help perform incident response activities for the organization. R1: All roles and responsibilities involving cybersecurity incident response should be documented in an organization’s policies. R2: All appropriate individuals or parties should be designated the authority necessary to fulfill their incident response- related responsibilities. R3: See the recommendation for GV.RR.

Row 6: CSF Element: GV.RR-03 | CSF Element Description: Adequate resources are allocated commensurate with the cybersecurity risk strategy, roles, responsibilities, and policies | Priority: Low

Row 7: CSF Element: GV.RR-04 | CSF Element Description: Cybersecurity is included in human resources practices | Priority: Low

Row 8: CSF Element: GV.PO (Policy) | CSF Element Description: Organizational cybersecurity policy is established, communicated, and enforced | Priority: High | Recommendations, Considerations, Notes: R1: Cybersecurity policies should include an incident response policy.

Row 9: CSF Element: GV.PO-01 | CSF Element Description: Policy for managing cybersecurity risks is established based on organizational context, cybersecurity strategy, and priorities and is communicated and enforced | Priority: Low

Row 10: CSF Element: GV.PO-02 | CSF Element Description: Policy for managing cybersecurity risks is reviewed, | Priority: Low

[[PAGE:22;PRINTED:14]]

Extracted table 1 (page 22):

Row 1: CSF Element: Continuation from previous page (before page 22) | CSF Element Description: updated, communicated, and enforced to reflect changes in requirements, threats, technology, and organizational mission

Row 2: CSF Element: GV.OV (Oversight) | CSF Element Description: Results of organization-wide cybersecurity risk management activities and performance are used to inform, improve, and adjust the risk management strategy | Priority: Low

Row 3: CSF Element: GV.OV-01 | CSF Element Description: Cybersecurity risk management strategy outcomes are reviewed to inform and adjust strategy and direction | Priority: Medium | Recommendations, Considerations, Notes: R1: Take past cybersecurity incidents into account when adjusting the organization’s cybersecurity risk management strategy and direction.

Row 4: CSF Element: GV.OV-02 | CSF Element Description: The cybersecurity risk management strategy is reviewed and adjusted to ensure coverage of organizational requirements and risks | Priority: Medium | Recommendations, Considerations, Notes: R1: Take risks from past cybersecurity incidents into account when reviewing the organization’s cybersecurity risk management strategy.

Row 5: CSF Element: GV.OV-03 | CSF Element Description: Organizational cybersecurity risk management performance is evaluated and reviewed for adjustments needed | Priority: Low

Row 6: CSF Element: GV.SC (Cybersecurity Supply Chain Risk Management) | CSF Element Description: Cyber supply chain risk management processes are identified, established, managed, monitored, and improved by organizational stakeholders | Priority: Low

Row 7: CSF Element: GV.SC-01 | CSF Element Description: A cybersecurity supply chain risk management program, strategy, objectives, policies, and processes are established and agreed to by organizational stakeholders | Priority: Low

Row 8: CSF Element: GV.SC-02 | CSF Element Description: Cybersecurity roles and responsibilities for suppliers, customers, and partners are established, communicated, and coordinated internally and externally | Priority: Low | Recommendations, Considerations, Notes: N1: See GV.RR-02 for additional information on cybersecurity incident response-related roles and responsibilities for third parties.

Row 9: CSF Element: GV.SC-03 | CSF Element Description: Cybersecurity supply chain risk management is integrated into cybersecurity and enterprise risk management, risk assessment, and improvement processes | Priority: Low

Row 10: CSF Element: GV.SC-04 | CSF Element Description: Suppliers are known and prioritized by criticality | Priority: Low

[[PAGE:23;PRINTED:15]]

Extracted table 1 (page 23):

Row 1: CSF Element: GV.SC-05 | CSF Element Description: Requirements to address cybersecurity risks in supply chains are established, prioritized, and integrated into contracts and other types of agreements with suppliers and other relevant third parties | Priority: Medium | Recommendations, Considerations, Notes: R1: Cybersecurity supply chain risk management requirements should include cybersecurity performance and vulnerability, threat, and incident disclosure and information sharing.

Row 2: CSF Element: GV.SC-06 | CSF Element Description: Planning and due diligence are performed to reduce risks before entering into formal supplier or other third-party relationships | Priority: Low

Row 3: CSF Element: GV.SC-07 | CSF Element Description: The risks posed by a supplier, their products and services, and other third parties are understood, recorded, prioritized, assessed, responded to, and monitored over the course of the relationship | Priority: Low

Row 4: CSF Element: GV.SC-08 | CSF Element Description: Relevant suppliers and other third parties are included in incident planning, response, and recovery activities | Priority: Medium | Recommendations, Considerations, Notes: N1: The GV.SC-08 Subcategory is specific to incident planning, response, and recovery. N2: See ID.IM-02 for more information on tests and exercises.

Row 5: CSF Element: GV.SC-09 | CSF Element Description: Supply chain security practices are integrated into cybersecurity and enterprise risk management programs, and their performance is monitored throughout the technology product and service life cycle | Priority: Low

Row 6: CSF Element: GV.SC-10 | CSF Element Description: Cybersecurity supply chain risk management plans include provisions for activities that occur after the conclusion of a partnership or service agreement | Priority: Low

Row 7: CSF Element: ID (Identify) | CSF Element Description: The organization’s current cybersecurity risks are understood | Priority: Medium | Recommendations, Considerations, Notes: N1: All Identify Categories are beneficial for preventing, responding to, and recovering from incidents.

Row 8: CSF Element: ID.AM (Asset Management) | CSF Element Description: Assets (e.g., data, hardware, software, systems, facilities, services, people) that enable the organization to achieve business purposes are identified and managed consistent with their relative importance to organizational objectives and the organization’s risk strategy | Priority: Medium | Recommendations, Considerations, Notes: N1: All asset management information can be helpful to incident responders in many ways, such as understanding the impact of an incident, identifying other assets that may be targeted, and prioritizing response and recovery efforts.

Row 9: CSF Element: ID.AM-01 | CSF Element Description: Inventories of hardware managed by the organization are maintained | Priority: Medium | Recommendations, Considerations, Notes: R1: Make current and automatically updated inventories of the internal and external hardware used by the organization

are maintained external hardware used by the organization

[[PAGE:24;PRINTED:16]]

Extracted table 1 (page 24):

Row 1: CSF Element: Continuation from previous page (before page 24) | Recommendations, Considerations, Notes: available for use in finding and addressing vulnerabilities, monitoring operations and usage to detect adverse cybersecurity events, and identifying “shadow IT” usage.

Row 2: CSF Element: ID.AM-02 | CSF Element Description: Inventories of software, services, and systems managed by the organization are maintained | Priority: Medium | Recommendations, Considerations, Notes: R1: Make current and automatically updated inventories of the internal and external software, services, and systems used by the organization available for use in finding and addressing vulnerabilities, monitoring operations and usage to detect adverse cybersecurity events, and identifying “shadow IT” usage.

Row 3: CSF Element: ID.AM-03 | CSF Element Description: Representations of the organization’s authorized network communication and internal and external network data flows are maintained | Priority: Medium | Recommendations, Considerations, Notes: N1: Maintaining network data flow representations can improve the accuracy of detecting malicious data flows and communication. C1: Consider leveraging automation and zero trust architectures to automatically create and maintain network data flow representations.

Row 4: CSF Element: ID.AM-04 | CSF Element Description: Inventories of services provided by suppliers are maintained | Priority: Medium | Recommendations, Considerations, Notes: R1: Current and automatically updated inventories of the services provided by the organization’s suppliers should be available for use in finding and addressing vulnerabilities, monitoring operations and usage to detect adverse cybersecurity events, and identifying “shadow IT” usage.

Row 5: CSF Element: ID.AM-05 | CSF Element Description: Assets are prioritized based on classification, criticality, resources, and impact on the mission | Priority: Medium | Recommendations, Considerations, Notes: R1: Prioritizing the organization’s assets — including hardware, software, services, systems, and data — and being aware of the dependencies between those and other assets should help indicate where the organization should focus its resources in terms of protection, detection, response, and recovery.

Row 6: CSF Element: ID.AM-07 | CSF Element Description: Inventories of data and corresponding metadata for designated data types are maintained | Priority: Medium | Recommendations, Considerations, Notes: R1: Having data inventories that include data classifications, owners, and logical and physical locations should provide valuable information on what data may have been involved in an incident.

Row 7: CSF Element: ID.AM-08 | CSF Element Description: Systems, hardware, software, services, and data are managed throughout their life cycles | Priority: Medium | Recommendations, Considerations, Notes: R1: Managing hardware, software, services, and systems throughout their life cycles should take cybersecurity into consideration, such as configuring them securely, reducing attack surfaces, and updating inventory information as assets are transferred or relocated.

Row 8: CSF Element: ID.RA (Risk Assessment) | CSF Element Description: The cybersecurity risk to the organization, assets, and individuals is understood by the organization | Priority: Medium | Recommendations, Considerations, Notes: N1: Risk assessment practices are critical for reducing the number of incidents that occur and the impacts they cause. Risk assessment is a vast topic that is outside of

organization assessment is a vast topic that is outside of

[[PAGE:25;PRINTED:17]]

Extracted table 1 (page 25):

Row 1: CSF Element: Continuation from previous page (before page 25) | Recommendations, Considerations, Notes: the scope of this Profile other than to summarize its importance for incident response. N2: See [SP800-37r2] for more information on cybersecurity risk. N3: See [SP800-30r1] for more information on cybersecurity risk assessment.

Row 2: CSF Element: ID.RA-01 | CSF Element Description: Vulnerabilities in assets are identified, validated, and recorded | Priority: Medium | Recommendations, Considerations, Notes: R1: Understand current known cybersecurity vulnerabilities to make informed decisions when assessing risks. This should include all types of known cybersecurity vulnerabilities, such as flaws in software (including firmware and software-based services) developed by the organization and third parties, software misconfigurations, network and system design and implementation weaknesses, physical vulnerabilities and resilience issues in facilities that house computing assets, and integrity violations in hardware and software (e.g., counterfeit, evidence of tampering). N1: See the notes for ID.RA.

Row 3: CSF Element: ID.RA-02 | CSF Element Description: Cyber threat intelligence is received from information sharing forums and sources | Priority: High | Recommendations, Considerations, Notes: N1: Cyber threat intelligence (CTI) is threat information that has been aggregated, transformed, analyzed, interpreted, or enriched to provide the necessary context for decision-making processes. Organizations can receive CTI from automated CTI feeds, information sharing forums, and other sources. N2: CTI is useful for incident response and recovery in several ways, including obtaining information on new threats, improving the accuracy of cybersecurity technologies with incident detection or response capabilities, and understanding the tactics, techniques, and procedures (TTPs) used by attackers. TTPs describe the behavior of an actor. Information on threats and their TTPs is widely available through repositories and knowledge bases. N3: [SP800-150] provides guidelines on consuming, using, and storing CTIs, as well as establishing CTI relationships. N4: See the notes for ID.RA.

Row 4: CSF Element: ID.RA-03 | CSF Element Description: Internal and external threats to the organization are identified and recorded | Priority: Medium | Recommendations, Considerations, Notes: R1: Identify internal and external threats during routine operations and from CTI. N1: Other possible methods that organizations could consider for identifying

[[PAGE:26;PRINTED:18]]

Extracted table 1 (page 26):

Row 1: CSF Element: Continuation from previous page (before page 26) | Recommendations, Considerations, Notes: threats include threat hunting and the use of deception technologies. N2: See the notes for ID.RA.

Row 2: CSF Element: ID.RA-04 | CSF Element Description: Potential impacts and likelihoods of threats exploiting vulnerabilities are identified and recorded | Priority: Medium | Recommendations, Considerations, Notes: N1: Recording the potential impacts and likelihoods of threats exploiting vulnerabilities is necessary for determining risk. N2: See the notes for ID.RA.

Row 3: CSF Element: ID.RA-05 | CSF Element Description: Threats, vulnerabilities, likelihoods, and impacts are used to understand inherent risk and inform risk response prioritization | Priority: High | Recommendations, Considerations, Notes: R1: Organizations with mechanisms in place for estimating cybersecurity risk as part of their cybersecurity risk management programs should use those mechanisms for incident response purposes. C1: Consider using threat modeling and other methods to inform the understanding of attack vectors, attack surfaces, and lateral paths through organizational assets, among other factors that contribute to risk. N1: See the notes for ID.RA.

Row 4: CSF Element: ID.RA-06 | CSF Element Description: Risk responses are chosen, prioritized, planned, tracked, and communicated | Priority: High | Recommendations, Considerations, Notes: N1: Risk responses are needed to prevent future incidents from occurring and existing incidents from reoccurring. R1: The organization’s policies, processes, and procedures should provide guidance (e.g., criteria) for making decisions regarding appropriate risk responses in various situations. N2: The four types of risk responses are 1) Accept (accept the risk as is), 2) Mitigate (reduce the risk by eliminating the vulnerabilities and/or deploying additional security controls to reduce vulnerability exploitation), 3) Transfer (reduce the risk by sharing some of the consequences with another party), and 4) Avoid (ensure that the risk does not occur by eliminating the attack surface). N3: See [IR8286] for more information on risk responses. N4: See the notes for ID.RA.

Row 5: CSF Element: ID.RA-07 | CSF Element Description: Changes and exceptions are managed, assessed for risk impact, recorded, and tracked | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for ID.RA.

Row 6: CSF Element: ID.RA-08 | CSF Element Description: Processes for receiving, analyzing, and responding to vulnerability disclosures are established | Priority: Medium | Recommendations, Considerations, Notes: N1: A vulnerability disclosure is when a third party reports a suspected vulnerability in one of the organization’s systems to the organization. N2: See [SP800-216] for more information on vulnerability disclosure. N3: See Section 4.5.2 of [SP800-150] for guidance on using data formats that may

[[PAGE:27;PRINTED:19]]

Extracted table 1 (page 27):

Row 1: CSF Element: Continuation from previous page (before page 27) | Recommendations, Considerations, Notes: assist with maintaining cross-references between asset inventories and sources of vulnerability disclosures. N4: See the notes for ID.RA.

Row 2: CSF Element: ID.RA-09 | CSF Element Description: The authenticity and integrity of hardware and software are assessed prior to acquisition and use | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for ID.RA.

Row 3: CSF Element: ID.RA-10 | CSF Element Description: Critical suppliers are assessed prior to acquisition | Priority: Low | Recommendations, Considerations, Notes: N1: See the notes for ID.RA.

Row 4: CSF Element: ID.IM (Improvement) | CSF Element Description: Improvements to organizational cybersecurity risk management processes, procedures, and activities are identified across all CSF Functions | Priority: Medium | Recommendations, Considerations, Notes: N1: See the note for ID.

Row 5: CSF Element: ID.IM-01 | CSF Element Description: Improvements are identified from evaluations | Priority: Medium | Recommendations, Considerations, Notes: R1: Periodically evaluate incident response program performance to identify problems and deficiencies that should be corrected. N1: Possible evaluation forms include self- assessments, third-party assessments, and independent audits.

Row 6: CSF Element: ID.IM-02 | CSF Element Description: Improvements are identified from security tests and exercises, including those done in coordination with suppliers and relevant third parties | Priority: High | Recommendations, Considerations, Notes: N1: Incident response exercises and tests may provide helpful information for program evaluation and prepare staff and involved third parties (e.g., critical service providers and product suppliers) for future incident response activities. N2: See [SP800-84] for more information on simulations, tabletop discussions, and other forms of exercises.

Row 7: CSF Element: ID.IM-03 | CSF Element Description: Improvements are identified from the execution of operational processes, procedures, and activities | Priority: High | Recommendations, Considerations, Notes: N1: The execution of operational processes, procedures, and activities includes all incident response and recovery efforts. N2: Improvements that affect incident response can be made to the incident response program itself (e.g., plan, policy, processes, procedures) or to other aspects of the organization’s cybersecurity risk management activities (e.g., identifying TTPs that are not currently being blocked by safeguards or flagged by detection technologies). N3: Improvements are often identified when creating follow-up reports for incidents or holding “lessons learned” meetings when an incident’s recovery efforts are concluding, especially if the incident was major. This provides an opportunity to review what happened, what actions were taken, and how effective those actions were, as well as hear from all

[[PAGE:28;PRINTED:20]]

Extracted table 1 (page 28):

Row 1: CSF Element: Continuation from previous page (before page 28) | Recommendations, Considerations, Notes: parties involved in the incident. Such a meeting can help identify and prioritize potential improvements to the organization’s incident response program and cybersecurity risk management efforts.

Row 2: CSF Element: ID.IM-04 | CSF Element Description: Incident response plans and other cybersecurity plans that affect operations are established, communicated, maintained, and improved | Priority: High | Recommendations, Considerations, Notes: N1: Several types of cybersecurity plans are relevant to incident response, including 1) incident response plans, which provide the roadmap for implementing the incident response capability; 2) vulnerability management plans, which help identify and assess all types of vulnerabilities and prioritize, test, and implement risk responses; and 3) business continuity plans. R1: Synchronize business continuity plans with incident response plans since incidents can undermine business resilience. R2: Review and update all cybersecurity plans periodically or when a need for significant improvements is identified. R3: Base each cybersecurity plan on the organization’s unique requirements, mission, size, structure, and functions. R4: Each cybersecurity plan should identify the resources and management support needed to carry it out successfully. N2: Business continuity planning professionals who are made aware of cybersecurity incidents and their impacts can fine-tune business impact assessments, risk assessments, and continuity of operations plans. Further, because business continuity planners have extensive expertise in minimizing operational disruption during severe circumstances, they may be valuable in planning responses to specific incident types, such as denial-of- service (DoS) conditions.

Row 3: CSF Element: PR (Protect) | CSF Element Description: Safeguards to manage the organization’s cybersecurity risks are used | Priority: Medium | Recommendations, Considerations, Notes: N1: Lowering the number of incidents shortens operational disruptions, allows response teams to focus on high-impact situations, and reduces the impact of incidents that do occur (e.g., by making it harder for attackers to move laterally throughout an environment and, thus, slowing them down). N2: Understanding the protection mechanisms in place can help personnel deploy methods to detect protection failures and bypasses.

[[PAGE:29;PRINTED:21]]

Extracted table 1 (page 29):

Row 1: CSF Element: Continuation from previous page (before page 29) | Recommendations, Considerations, Notes: N3: It is outside of the scope of this Profile to provide recommendations and considerations on protecting assets, other than a few notes of practices that specifically benefit incident response activities.

Row 2: CSF Element: PR.AA (Identity Management, Authentication, and Access Control) | CSF Element Description: Access to physical and logical assets is limited to authorized users, services, and hardware and managed commensurate with the assessed risk of unauthorized access | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 3: CSF Element: PR.AA-01 | CSF Element Description: Identities and credentials for authorized users, services, and hardware are managed by the organization | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 4: CSF Element: PR.AA-02 | CSF Element Description: Identities are proofed and bound to credentials based on the context of interactions | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 5: CSF Element: PR.AA-03 | CSF Element Description: Users, services, and hardware are authenticated | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 6: CSF Element: PR.AA-04 | CSF Element Description: Identity assertions are protected, conveyed, and verified | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 7: CSF Element: PR.AA-05 | CSF Element Description: Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 8: CSF Element: PR.AA-06 | CSF Element Description: Physical access to assets is managed, monitored, and enforced commensurate with risk | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 9: CSF Element: PR.AT (Awareness and Training) | CSF Element Description: The organization’s personnel are provided with cybersecurity awareness and training so that they can perform their cybersecurity-related tasks | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 10: CSF Element: PR.AT-01 | CSF Element Description: Personnel are provided with awareness and training so that they possess the knowledge and skills to perform general tasks with cybersecurity risks in mind | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 11: CSF Element: PR.AT-02 | CSF Element Description: Individuals in specialized roles are provided with awareness and training so that they possess the knowledge and skills to perform relevant tasks with cybersecurity risks in mind | Priority: Medium | Recommendations, Considerations, Notes: R1: Role-based training should include incident-related responsibilities. N1: See the notes for PR.

[[PAGE:30;PRINTED:22]]

Extracted table 1 (page 30):

Row 1: CSF Element: PR.DS (Data Security) | CSF Element Description: Data are managed consistent | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 2: CSF Element: Security) | CSF Element Description: with the organization’s risk strategy to protect the confidentiality, integrity, and availability of information

Row 3: CSF Element: PR.DS-01 | CSF Element Description: The confidentiality, integrity, and availability of data-at-rest are protected | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 4: CSF Element: PR.DS-02 | CSF Element Description: The confidentiality, integrity, and availability of data-in- transit are protected | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 5: CSF Element: PR.DS-10 | CSF Element Description: The confidentiality, integrity, and availability of data-in-use are protected | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 6: CSF Element: PR.DS-11 | CSF Element Description: Backups of data are created, protected, maintained, and tested | Priority: High | Recommendations, Considerations, Notes: N1: Backups can be particularly important for recovery purposes when data integrity or availability is affected. N1: See the notes for PR.

Row 7: CSF Element: PR.PS (Platform Security) | CSF Element Description: The hardware, software (e.g., firmware, operating systems, applications), and services of physical and virtual platforms are managed consistent with the organization’s risk strategy to protect their confidentiality, integrity, and availability | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 8: CSF Element: PR.PS-01 | CSF Element Description: Configuration management practices are established and applied | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 9: CSF Element: PR.PS-02 | CSF Element Description: Software is maintained, replaced, and removed commensurate with risk | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 10: CSF Element: PR.PS-03 | CSF Element Description: Hardware is maintained, replaced, and removed commensurate with risk | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 11: CSF Element: PR.PS-04 | CSF Element Description: Log records are generated and made available for continuous monitoring | Priority: Medium | Recommendations, Considerations, Notes: N1: Logs are particularly important for recording and preserving information that is vital to incident detection, response, and recovery activities. N2: For more information on log management, see [SP800-92r1]. N3: See the notes for PR.

Row 12: CSF Element: PR.PS-05 | CSF Element Description: Installation and execution of unauthorized software are prevented | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 13: CSF Element: PR.PS-06 | CSF Element Description: Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle | Priority: Medium | Recommendations, Considerations, Notes: N1: For more information on secure software development practices, including responding to vulnerabilities or incidents that involve released software, see [SP800- 218]. N2: See the notes for PR.

[[PAGE:31;PRINTED:23]]

Extracted table 1 (page 31):

Row 1: CSF Element: PR.IR (Technology Infrastructure Resilience) | CSF Element Description: Security architectures are | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 2: CSF Element: Infrastructure | CSF Element Description: managed with the

Row 3: CSF Element: Resilience) | CSF Element Description: organization’s risk strategy to protect asset confidentiality, integrity, and availability, and organizational resilience

Row 4: CSF Element: PR.IR-01 | CSF Element Description: Networks and environments are protected from unauthorized logical access and usage | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 5: CSF Element: PR.IR-02 | CSF Element Description: The organization’s technology assets are protected from environmental threats | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 6: CSF Element: PR.IR-03 | CSF Element Description: Mechanisms are implemented to achieve resilience requirements in normal and adverse situations | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

Row 7: CSF Element: PR.IR-04 | CSF Element Description: Adequate resource capacity to ensure availability is maintained | Priority: Medium | Recommendations, Considerations, Notes: N1: See the notes for PR.

ensure availability is maintained

## 3.2. Incident Response
Table 3 contains the second part of the Community Profile: Incident Response.
Note: All of the CSF elements in this part of the Profile are specific to
responding to incidents, so they have higher priorities with respect to
incident response than those in the first part. Accordingly, all CSF
elements in this part have recommendations or considerations.
Table 3. CSF 2.0 Community Profile part 2: Incident Response

Extracted table 2 (page 31):

Row 1: CSF Element: DE (Detect) | CSF Element Description: Possible cybersecurity attacks and compromises are found and analyzed | Priority: High | Recommendations, Considerations, Notes: N1: The Detect Function encompasses all of the monitoring and analysis activities performed to find and characterize potentially adverse events and, in turn, find cybersecurity incidents.

Row 2: CSF Element: DE.CM (Continuous Monitoring) | CSF Element Description: Assets are monitored to find anomalies, indicators of compromise, and other potentially adverse events | Priority: High | Recommendations, Considerations, Notes: R1: Continuous monitoring for unauthorized activity, deviations from expected activity, and changes in security posture should involve the following types of assets at all times: networks and network services; computing hardware and software, runtime environments, and their data; the physical environment; personnel activity and technology usage; and external service provider activities. C1: Consider using cyber threat information with continuous monitoring to help identify potentially malicious activities that may have otherwise been considered benign.

[[PAGE:32;PRINTED:24]]

Extracted table 1 (page 32):

Row 1: CSF Element: Continuation from previous page (before page 32) | Recommendations, Considerations, Notes: R2: Tune the continuous monitoring technologies to reduce false positives and false negatives to acceptable levels.

Row 2: CSF Element: DE.CM-01 | CSF Element Description: Networks and network services are monitored to find potentially adverse events | Priority: High | Recommendations, Considerations, Notes: R1: Monitoring should include wired and wireless networks, network communications and flows, network services (e.g., DNS and BGP), and the presence of unauthorized or rogue networks within facilities.

Row 3: CSF Element: DE.CM-02 | CSF Element Description: The physical environment is monitored to find potentially adverse events | Priority: High | Recommendations, Considerations, Notes: R1: Monitoring the physical environment should include all successful and failed access attempts into all controlled areas, the movement of people and equipment into and out of secure areas of facilities, and signs of tampering with physical access controls.

Row 4: CSF Element: DE.CM-03 | CSF Element Description: Personnel activity and technology usage are monitored to find potentially adverse events | Priority: High | Recommendations, Considerations, Notes: R1: Monitoring personnel activity and technology usage should include anomalous user activity or unusual patterns of activity, authentication and logical access attempts, and the use of deception technology.

Row 5: CSF Element: DE.CM-06 | CSF Element Description: External service provider activities and services are monitored to find potentially adverse events | Priority: High | Recommendations, Considerations, Notes: R1: Monitoring external service provider activities and services should include remote and on-site administration and maintenance activities that providers perform on organizational systems and deviations from expected behavior by cloud-based services, internet service providers, and other service providers.

Row 6: CSF Element: DE.CM-09 | CSF Element Description: Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events | Priority: High | Recommendations, Considerations, Notes: R1: Monitor email, web, file sharing, collaboration services, and other common attack vectors to detect malware, phishing, data leaks, exfiltration, and other adverse events. R2: Monitor authentication attempts to identify attacks against credentials and unauthorized credential use. R3: Monitor software and hardware configurations for deviations from security baselines. R4: Monitor hardware and software, including cybersecurity protection mechanisms, for signs of tampering, failure, or compromise. R5: Monitor endpoints for cyber health issues (e.g., missing patches, malware infections, or unauthorized software), and redirect endpoints with issues to a remediation environment before access is authorized.

[[PAGE:33;PRINTED:25]]

Extracted table 1 (page 33):

Row 1: CSF Element: DE.AE (Adverse Event Analysis) | CSF Element Description: Anomalies, indicators of compromise, and other potentially adverse events are analyzed to characterize the events and detect cybersecurity incidents | Priority: High | Recommendations, Considerations, Notes: N1: Adverse event analysis involves studying the data on potentially adverse events collected by continuous monitoring to find possible attacks and compromises and declaring when an incident has occurred so as to initiate incident response activities. R1: The volume of potentially adverse events to be analyzed is generally quite high, so organizations should rely on technical solutions that filter large event datasets down to a subset that is suitable for human viewing and analysis. N2: The fidelity of events varies based on many factors. Anomalies may have benign or malicious foundations. Some incidents are relatively easy to find amid the noise, while others require deep, specialized technical knowledge and experience. N3: CTI can be invaluable in detecting malicious activity early, reducing its impact, and shortening recovery time. Signs of an incident may be more obvious later in the attack life cycle, but the incident’s impact and scope may be much larger. R2: Organizations should strive to find incidents earlier in the attack life cycle and take a proactive approach to incident detection and response.

Row 2: CSF Element: DE.AE-02 | CSF Element Description: Potentially adverse events are analyzed to better understand associated activities | Priority: High | Recommendations, Considerations, Notes: R1: Use tools (e.g., security information and event management [SIEM]; security orchestration, automation, and response [SOAR]) to continuously monitor log events for known malicious and suspicious activity and to generate reports on their findings. R2: Utilize up-to-date CTI in log analysis tools to improve detection accuracy and characterize threat actors, their methods, and indicators of compromise. R3: Regularly conduct manual reviews of log events for technologies that cannot be sufficiently monitored through automation.

Row 3: CSF Element: DE.AE-03 | CSF Element Description: Information is correlated from multiple sources | Priority: High | Recommendations, Considerations, Notes: R1: Constantly transfer the log data generated by other sources to a relatively small number of log servers. R2: Use event correlation technology (e.g., SIEM, SOAR) to gather pieces of related data captured by multiple sources. R3: Utilize CTI to help correlate events among log sources.

[[PAGE:34;PRINTED:26]]

Extracted table 1 (page 34):

Row 1: CSF Element: DE.AE-04 | CSF Element Description: The estimated impact and scope of adverse events are understood | Priority: High | Recommendations, Considerations, Notes: R1: Estimate the impact and scope of adverse events through automated (e.g., SIEM, SOAR) and/or manual means, and review and refine the estimates.

Row 2: CSF Element: DE.AE-06 | CSF Element Description: Information on adverse events is provided to authorized staff and tools | Priority: High | Recommendations, Considerations, Notes: R1: Generate alerts and provide them to cybersecurity and incident response tools and staff (e.g., the SOC and incident responders). R2: Make log analysis findings accessible to incident responders and other authorized personnel at all times. R3: Consider automatically creating and assigning tickets in the organization’s ticketing system when certain types of alerts occur.

Row 3: CSF Element: DE.AE-07 | CSF Element Description: Cyber threat intelligence and other contextual information are integrated into the analysis | Priority: High | Recommendations, Considerations, Notes: R1: Integrate up-to-date CTI and other contextual information (e.g., asset inventories) into adverse event analysis to improve detection accuracy and characterize threat actors, their methods, and indicators of compromise. R2: Rapidly acquire and analyze vulnerability disclosures for the organization’s technologies from suppliers, vendors, and third-party security advisories. N1: See [SP800-150] for guidelines on consuming, using, and storing CTIs, as well as establishing CTI relationships.

Row 4: CSF Element: DE.AE-08 | CSF Element Description: Incidents are declared when adverse events meet the defined incident criteria | Priority: High | Recommendations, Considerations, Notes: R1: Apply incident criteria to known and assumed characteristics of analyzed activity, and consider known false positives to determine whether an incident should be declared.

Row 5: CSF Element: RS (Respond) | CSF Element Description: Actions regarding a detected cybersecurity incident are taken | Priority: High | Recommendations, Considerations, Notes: N1: The Respond Function is at the core of incident response activities.

Row 6: CSF Element: RS.MA (Incident Management) | CSF Element Description: Responses to detected cybersecurity incidents are managed | Priority: High | Recommendations, Considerations, Notes: N1: Incident management involves overseeing responses to all incidents and shifting priorities and resources as needed. Evaluating the overall risk from an incident and applying the appropriate prioritization are perhaps the most critical decision points in the incident response process. R1: Because of resource limitations, incidents should not be handled on a first- come, first-served basis. R2: Incident triage, prioritization, escalation, and elevation and decisions regarding when to initiate recovery processes should all be based on a set of risk evaluation factors. This set can range

[[PAGE:35;PRINTED:27]]

Extracted table 1 (page 35):

Row 1: CSF Element: Continuation from previous page (before page 35) | Recommendations, Considerations, Notes: from simple to incredibly complex, depending on the needs and maturity of an organization. N2: Examples of possible risk evaluation factors include asset criticality, functional impact of the incident, data impact of the incident, stage of observed activity, threat actor characterization, and recoverability. R3: The incident response status should be tracked for each incident along with pertinent information, such as an incident summary, indicators of compromise related to the incident, the status and expected time frame for each assigned action, and next steps to be taken.

Row 2: CSF Element: RS.MA-01 | CSF Element Description: The incident response plan is executed in coordination with relevant third parties once an incident is declared | Priority: High | Recommendations, Considerations, Notes: R1: Detection technologies should automatically report incidents that they have confirmed. C1: Consider designating an incident lead for each incident. R2: If appropriate, contact the organization’s incident response service provider to request assistance. R3: Initiate execution of other cybersecurity plans as needed (e.g., business continuity and disaster recovery plans) to support incident response.

Row 3: CSF Element: RS.MA-02 | CSF Element Description: Incident reports are triaged and validated | Priority: High | Recommendations, Considerations, Notes: R1: Perform a preliminary review of a new incident report to verify that a cybersecurity incident has occurred, then estimate the severity of the incident and the level of urgency needed to respond to it. R2: Have mechanisms in place for third parties to report possible incidents that involve the organization. Reports should be carefully monitored and taken seriously. For example, the organization might be contacted by a party claiming that its systems are being attacked by a system at the organization. External users may report other indicators, such as an unavailable service. Other incident response teams may also report incidents to the organization.

Row 4: CSF Element: RS.MA-03 | CSF Element Description: Incidents are categorized and prioritized | Priority: High | Recommendations, Considerations, Notes: R1: Perform a more detailed review of incidents to help categorize them by incident type (e.g., data breach, ransomware, account takeover, denial of service).

[[PAGE:36;PRINTED:28]]

Extracted table 1 (page 36):

Row 1: CSF Element: Continuation from previous page (before page 36) | Recommendations, Considerations, Notes: R2: Prioritize how quickly incident response should be performed for each incident based on its scope, likely impact, time- critical nature, and resource availability. R3: Select incident response strategies for active incidents by balancing the need to quickly recover from an incident with the need to observe the attacker or conduct a more thorough investigation. N1: Every response strategy decision has trade-offs. For example, a strategy that supports observing the attacker’s behavior or conducting a more thorough investigation may be at odds with the need to quickly return to normal operations.

Row 2: CSF Element: RS.MA-04 | CSF Element Description: Incidents are escalated or elevated as needed | Priority: High | Recommendations, Considerations, Notes: N1: Escalation generally refers to increasing resources or time frames, while elevation usually indicates involving a higher level of management in the response efforts. R1: Track and validate the status of all ongoing incidents so that incidents in need of more response resources or a change in response strategy can be identified and the necessary changes initiated rapidly.

Row 3: CSF Element: RS.MA-05 | CSF Element Description: The criteria for initiating incident recovery are applied | Priority: High | Recommendations, Considerations, Notes: R1: Apply incident recovery criteria to known and assumed characteristics of the incident to determine when an incident’s recovery processes should be initiated. R2: Take the possible operational disruption of incident recovery activities into account to determine when recovery

Row 4: CSF Element: RS.AN (Incident Analysis) | CSF Element Description: Investigations are conducted to ensure effective response and support forensics and recovery activities | Priority: High | Recommendations, Considerations, Notes: N1: The Incident Analysis Category focuses on investigating, determining, and documenting what has happened during an incident, as well as how and why it happened.

Row 5: CSF Element: RS.AN-03 | CSF Element Description: Analysis is performed to establish what has taken place during an incident and the root cause of the incident | Priority: High | Recommendations, Considerations, Notes: R1: Determine the sequence of events that have occurred during the incident and which assets and resources were involved in each of those events. R2: Attempt to determine what vulnerabilities, threats, and threat actors were directly or indirectly involved in the incident. R3: Analyze the incident to find the underlying or systemic root causes. R4: Check any deployed cyber deception technology for additional information on attacker behavior.

[[PAGE:37;PRINTED:29]]

Extracted table 1 (page 37):

Row 1: CSF Element: Continuation from previous page (before page 37) | Recommendations, Considerations, Notes: N1: This information may also be helpful for identifying weaknesses in cybersecurity risk management that should be addressed to prevent similar incidents from occurring in the future.

Row 2: CSF Element: RS.AN-06 | CSF Element Description: Actions performed during an investigation are recorded, and the records’ integrity and provenance are preserved | Priority: High | Recommendations, Considerations, Notes: N1: Facts discovered and actions taken during incident response tasks can be recorded by many means, including a paper logbook, audio/video recordings, or automatic session monitoring and logging, as permitted by the organization’s incident response plan and policy. R1: Safeguard the confidentiality and integrity of incident response records, and ensure that only authorized personnel have access. N2: Incident response records can contain sensitive information, such as data on exploited vulnerabilities, recent data breaches, and users who may have performed inappropriate actions. The incident lead is often responsible for ensuring that incident response records are properly safeguarded.

Row 3: CSF Element: RS.AN-07 | CSF Element Description: Incident data and metadata are collected, and their integrity and provenance are preserved | Priority: High | Recommendations, Considerations, Notes: N1: Many incident responses involve the collection of incident data and metadata. Formal evidence gathering and handling using chain-of-custody procedures might not be performed for every incident that occurs (e.g., most malware incidents will not result in prosecution). However, collected incident data is still considered evidence, which is defined as “grounds for belief or disbelief; data on which to base proof or to establish truth or falsehood” [SP800-160v1]. R1: Collect and retain evidence from an incident in accordance with the organization’s evidence preservation procedures and data retention policies, and consider factors such as the possibility of prosecution, and the cost of retaining the data and the hardware and software needed to access the data in the future.

Row 4: CSF Element: RS.AN-08 | CSF Element Description: An incident’s magnitude is estimated and validated | Priority: High | Recommendations, Considerations, Notes: N1: Determining the incident’s magnitude is often one of the most challenging aspects of incident response. R1: Look for indicators of compromise, evidence of persistence, and other signs of an incident on both the assets known to be targeted and other potential targets.

[[PAGE:38;PRINTED:30]]

Extracted table 1 (page 38):

Row 1: CSF Element: Continuation from previous page (before page 38) | Recommendations, Considerations, Notes: Skipping this activity or performing it in a superficial way may cause underestimation of the incident’s magnitude, thus allowing the incident to continue indefinitely on other targets without the organization’s knowledge or monitoring.

Row 2: CSF Element: RS.CO (Incident Response Reporting and Communication) | CSF Element Description: Response activities are coordinated with internal and external stakeholders, as required by laws, regulations, or policies | Priority: High | Recommendations, Considerations, Notes: N1: Incident response reporting and communication activities tend to fall into four categories. Incident coordination involves communicating current and planned incident response activities for a particular incident among the internal and external parties with incident response roles and responsibilities. Incident notification involves formally informing affected customers, employees, partners, regulators, or others about a data breach or other incident. Public communication involves communicating to the public about the status of a particular incident, such as responding to media inquiries. Incident information sharing involves sharing cybersecurity threat information with others, usually voluntarily, based on activity observed within the organization’s technology assets. R1: Organizations should have mechanisms in place in advance to coordinate with affected parties about incidents when needed.

Row 3: CSF Element: RS.CO-02 | CSF Element Description: Internal and external stakeholders are notified of incidents | Priority: High | Recommendations, Considerations, Notes: R1: When an incident is analyzed and prioritized, the incident response team should coordinate with the appropriate individuals inside and outside of the organization so that all who need to be involved will play their roles. R2: Follow established procedures concerning incident coordination that include what must be reported to whom and at what times (e.g., initial notification, regular status updates). R3: Perform notifications in compliance with the current incident notification- related laws and regulations that pertain to the organization’s sectors, geographic locations, customer locations, and any other characteristics that apply to the organization. Incident notification is an evolving topic, and new laws and regulations are being established frequently.

[[PAGE:39;PRINTED:31]]

Extracted table 1 (page 39):

Row 1: CSF Element: Continuation from previous page (before page 39) | Recommendations, Considerations, Notes: R4: Notify affected third parties of data breaches and other cybersecurity incidents in accordance with regulatory, legal, and contractual requirements. R5: Notify law enforcement agencies and regulatory bodies of incidents based on criteria in the incident response plan and management approval. Designated individuals should contact these parties in a manner consistent with the requirements of the law and the organization’s policies and procedures.

Row 2: CSF Element: RS.CO-03 | CSF Element Description: Information is shared with designated internal and external stakeholders | Priority: High | Recommendations, Considerations, Notes: N1: Voluntary incident information sharing is often mutually beneficial because the same threats and attacks simultaneously affect multiple organizations. An example is sharing information about observed TTPs with a sector-specific Information Sharing and Analysis Center (ISAC). N2: Sharing defensive tactics between organizations can enhance overall situational awareness and increase the resiliency of all. There is a cost to threat actors to develop or purchase exploits and to deploy them. The effective identification and dissemination of detection techniques lowers the attackers’ return on investment and increases their costs. N3: Incident handlers might coordinate their efforts with colleagues at partner organizations to share tactical, technical information on mitigating an attack that spans those organizations. The organizations participating in this type of relationship are usually peers without authority over each other. In addition to choosing to share information, they may also pool resources to solve common problems. R1: Securely share information with stakeholders consistent with the organization’s response plans and information sharing agreements, including contracts with suppliers. R2: Regularly update senior leadership on the status of major incidents. R3: Notify human resources when malicious insider activity has occurred. R4: Establish and follow media communications procedures for incident response that comply with the

[[PAGE:40;PRINTED:32]]

Extracted table 1 (page 40):

Row 1: CSF Element: Continuation from previous page (before page 40) | Recommendations, Considerations, Notes: organization’s policies on media interaction and information disclosure.

Row 2: CSF Element: RS.MI (Incident Mitigation) | CSF Element Description: Activities are performed to prevent expansion of an event and mitigate its effects | Priority: High | Recommendations, Considerations, Notes: N1: Manually selecting containment and eradication actions may be easier and faster if the organization has criteria and procedures in place. Criteria could take the incident type into account (e.g., a cloud- based services compromise or a user endpoint ransomware infection) and use some of the risk evaluation factors in RS.MA. Another factor to consider is the duration of the containment measure (e.g., an emergency workaround that must be removed within hours, a temporary workaround to be removed within two weeks, or a permanent solution). The eradication measure’s duration could be similarly evaluated. R1: In some instances, organizations redirect an attacker to a sandbox so that they can monitor the attacker’s activity, usually to gather additional evidence. This delays containment and eradication activities. The incident response team should first discuss the feasibility of this strategy with the legal department before executing it. The intentional delay can be dangerous because an attacker could escalate unauthorized access or compromise other systems.

Row 3: CSF Element: RS.MI-01 | CSF Element Description: Incidents are contained | Priority: High | Recommendations, Considerations, Notes: N1: Containment refers to preventing the expansion of an incident. Containment can prevent additional damage and avoid overwhelming the organization’s resources. Most incidents require some form of containment. C1: Consider configuring cybersecurity technologies (e.g., antivirus software) and the cybersecurity features of other technologies (e.g., operating systems, network infrastructure devices) to automatically perform some containment actions, like quarantining malware, transferring a compromised endpoint to an isolated remediation network, or halting the execution of an infected container. C2: Consider authorizing third parties (e.g., the organization’s internet service providers and cloud service providers) to automatically act to contain certain types

[[PAGE:41;PRINTED:33]]

Extracted table 1 (page 41):

Row 1: CSF Element: Continuation from previous page (before page 41) | Recommendations, Considerations, Notes: of incidents (e.g., large-scale DDoS attacks) on behalf of the organization. R1: Allow incident handlers to manually select and perform containment actions instead of or in addition to automated containment measures.

Row 2: CSF Element: RS.MI-02 | CSF Element Description: Incidents are eradicated | Priority: High | Recommendations, Considerations, Notes: N1: Eradication refers to mitigating an incident’s effects. After containment, eradication may be necessary to eliminate persistence mechanisms and entry points, such as deleting malware, disabling breached user accounts, and identifying and mitigating all exploited vulnerabilities. R1: Identify all affected hosts and services within the organization so that all flaws and weaknesses can be remediated. C1: Consider configuring cybersecurity technologies and the cybersecurity features of other technologies (e.g., operating systems, network infrastructure devices) to automatically perform some eradication actions. C2: Consider authorizing third parties (e.g., the organization’s internet service providers and cloud service providers) to automatically act to eradicate certain types of incidents on behalf of the organization. R2: Allow incident handlers to manually select and perform eradication actions instead of or in addition to automated eradication measures.

Row 3: CSF Element: RC (Recover) | CSF Element Description: Assets and operations affected by a cybersecurity incident are restored | Priority: High | Recommendations, Considerations, Notes: N1: During incident recovery, personnel restore systems to normal operations, confirm that the systems are functioning normally, and (if applicable) remediate vulnerabilities to prevent similar incidents. N2: Recovery operations include restoring systems from clean backups, rebuilding systems, replacing compromised files with clean versions, installing patches, changing passwords, and tightening security controls. In intrusions where the threat actor is highly sophisticated and the full scope of their tactics is not revealed, it may be necessary to go as far as replacing the hardware (e.g., bare metal) of all of the compromised systems. N3: For more information on incident recovery, see [SP800-184].

[[PAGE:42;PRINTED:34]]

Extracted table 1 (page 42):

Row 1: CSF Element: RC.RP (Incident Recovery Plan Execution) | CSF Element Description: Restoration activities are performed to ensure operational availability of systems and services affected by cybersecurity incidents | Priority: High | Recommendations, Considerations, Notes: N1: Executing the incident recovery plan involves selecting, prioritizing, and performing recovery actions in a secure manner; verifying the integrity of recovered assets; declaring the end of incident recovery; and completing incident documentation. N2: For more information on incident recovery plans and plan execution, see [SP800-184].

Row 2: CSF Element: RC.RP-01 | CSF Element Description: The recovery portion of the incident response plan is executed once initiated from the incident response process | Priority: High | Recommendations, Considerations, Notes: R1: Begin recovery procedures during or after incident response processes. R2: Inform all individuals with recovery responsibilities about the plans for recovery and the authorizations required to implement each aspect of the plans.

Row 3: CSF Element: RC.RP-02 | CSF Element Description: Recovery actions are selected, scoped, prioritized, and performed | Priority: High | Recommendations, Considerations, Notes: R1: Recovery actions should take timeliness, precision, and reliability (e.g., restoring only the affected files versus restoring all files) into account. R2: Select recovery actions based on the criteria defined in the incident response plan and available resources. R3: Change planned recovery actions based on a reassessment of organizational needs and resources.

Row 4: CSF Element: RC.RP-03 | CSF Element Description: The integrity of backups and other restoration assets is verified before using them for | Priority: High | Recommendations, Considerations, Notes: R1: Check restoration assets for indicators of compromise, file corruption, and other integrity issues before use.

Row 5: CSF Element: RC.RP-04 | CSF Element Description: Critical mission functions and cybersecurity risk management are considered to establish post- incident operational norms | Priority: High | Recommendations, Considerations, Notes: R1: Validate that essential services are restored in the appropriate order. R2: Work with system owners to confirm the successful restoration of systems and the return to normal operations. R3: Monitor the performance of restored systems to verify the adequacy of the restoration.

Row 6: CSF Element: RC.RP-05 | CSF Element Description: The integrity of restored assets is verified, systems and services are restored, and normal operating status is confirmed | Priority: High | Recommendations, Considerations, Notes: R1: Check restored assets for indicators of compromise, and remediate the root causes of the incident before production use. R2: Verify the correctness and adequacy of the restoration actions taken before putting a restored system online.

Row 7: CSF Element: RC.RP-06 | CSF Element Description: The end of incident recovery is declared based on criteria, and incident-related documentation is completed | Priority: High | Recommendations, Considerations, Notes: R1: Prepare an after-action report that documents the incident itself, the response and recovery actions taken, and lessons learned.

[[PAGE:43;PRINTED:35]]

Extracted table 1 (page 43):

Row 1: CSF Element: RC.CO (Incident | CSF Element Description: Restoration activities are | Priority: High | Recommendations, Considerations, Notes: N1: Incident recovery communication is a

Row 2: CSF Element: Recovery | CSF Element Description: coordinated with internal and | Recommendations, Considerations, Notes: continuation of the communication

Row 3: CSF Element: Communication) | CSF Element Description: external parties | Recommendations, Considerations, Notes: activities in RS.CO.

Row 4: CSF Element: RC.CO-03 | CSF Element Description: Recovery activities and progress in restoring operational capabilities are communicated to designated internal and external stakeholders | Priority: High | Recommendations, Considerations, Notes: R1: Securely share recovery information, including restoration progress, consistent with response plans and information sharing agreements. R2: Regularly update senior leadership on recovery status and restoration progress for major incidents. R3: Follow the rules and protocols defined in contracts for incident information sharing between the organization and its suppliers. R4: Coordinate crisis communication between the organization and its critical suppliers.

Row 5: CSF Element: RC.CO-04 | CSF Element Description: Public updates on incident recovery are shared using approved methods and messaging | Priority: High | Recommendations, Considerations, Notes: R1: Follow the organization’s breach notification procedures for recovering from a data breach incident. R2: Explain the steps being taken to recover from the incident and to prevent a recurrence.

[[PAGE:44;PRINTED:36]]
