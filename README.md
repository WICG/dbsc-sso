# Device Bound Session Credentials for SSO Explainer

## Authors

* [Lucas Santos](https://github.com/lucasrsant), Google
* [Daniel Margolis](), Google
* [Daniel Rubery](), Google
* [Alex Ilin](), Google
* [Rob Starling](), Google

## Contributors

* [Arnar Birgisson](https://github.com/arnar), Google
* [Jan Wilken Dörrie](https://github.com/jdoerrie), Google
* [Veena Soman](https://github.com/Veena11), Microsoft

## Participate

[Issue tracker](https://github.com/w3c/webappsec-dbsc/issues)

## Table of Contents

<!-- START doctoc generated TOC please keep comment here to allow auto update -->
<!-- DON'T EDIT THIS SECTION, INSTEAD RE-RUN doctoc TO UPDATE -->


- [Introduction](#introduction)
- [Terminology](#terminology)
- [Relationship to DBSC(E) and Convergence](#relationship-to-dbsce-and-convergence)
- [Attack vector in depth](#attack-vector-in-depth)
- [High-level design](#high-level-design)
  - [Identity Provider's session initialization](#identity-providers-session-initialization)
  - [Relying Party's session initialization](#relying-partys-session-initialization)
  - [Session refresh](#session-refresh)
  - [Key access control and lifecycle](#key-access-control-and-lifecycle)
- [Component-level design](#component-level-design)
  - [Relying Party](#relying-party)
    - [SAML Assertion and OIDC Tokens](#saml-assertion-and-oidc-tokens)
    - [Key storage](#key-storage)
    - [DBSC session registration](#dbsc-session-registration)
  - [Identity Provider](#identity-provider)
    - [DBSC registration header](#dbsc-registration-header)
    - [Registration statement validation](#registration-statement-validation)
    - [Public and attestation keys storage](#public-and-attestation-keys-storage)
    - [User consent for key sharing](#user-consent-for-key-sharing)
    - [DBSC Key generation header](#dbsc-key-generation-header)
    - [Binding statement validation](#binding-statement-validation)
    - [SAML Assertions and OIDC tokens](#saml-assertions-and-oidc-tokens)
  - [User agent](#user-agent)
    - [Identity Provider registration statement](#identity-provider-registration-statement)
    - [Delegated key generation](#delegated-key-generation)
      - [Native Local Key Helper Integration](#native-local-key-helper-integration)
    - [Identity Provider binding statement](#identity-provider-binding-statement)
    - [Relying Party's session initialization](#relying-partys-session-initialization-1)
- [Alternatives Considered](#alternatives-considered)
  - [Relayed refreshes](#relayed-refreshes)
  - [IdP's key sharing](#idps-key-sharing)
  - [Sync vs Async key generation](#sync-vs-async-key-generation)
- [Privacy considerations](#privacy-considerations)

<!-- END doctoc generated TOC please keep comment here to allow auto update -->

## Introduction

Cookie theft has emerged as a highly effective method for compromising user accounts, surpassing credential theft (passwords) in efficacy due to intensified efforts to strengthen password-based security (e.g., 2SV and passkeys).

As the existing DBSC protocol lacks support for cross-origin SSO authentication, it creates a significant attack surface. This vulnerability arises if either the IdP or the RP fail to perform periodic proof-of-possession for securely stored cryptographic keys.

Furthermore, even if both parties adopt DBSC, they cannot definitively prove that the two DBSC sessions are bound to the same physical device, which opens another vulnerability: malware with temporary device access can compel the IdP to grant a sign-in to the RP, subsequently binding the RP session to an attacker-owned private key.

Additionally, if malware is present during user's sign-in to the IdP, it can bind that session to its own key material, leading to a "session init attack" where the attacker takes over the session. While **DBSC for SSO does not directly mitigate this specific vulnerability**, it empowers the IdP to integrate complementary technologies, such as mTLS, to enhance protection.

In “normal” two-party DBSC we say that malware at sign-in time is out of scope. This is reasonable because sign-in on that model is inherently infrequent and noisy for the user. That limits the scalability of malware that has to wait for the sign in ceremony to make sense to the user.

On the other hand, traditional cookie-based authentication of an established session is very frequent (every request) and totally silent. So that is ripe for scaled infostealer malware.

The reason this proposal is valuable and needed is that SSO authentication is somewhere in the middle: It’s relatively frequent (e.g. daily) and mostly invisible to the user apart from maybe some quick redirects. Generally no user action is needed.

This document is inspired by the [DBSC(E) Explainer](https://github.com/w3c/webappsec-dbsc/blob/main/DBSCE/Overview.md) and extends it into a unified flow covering consumer scenarios in addition to enterprise.

## Terminology

*  **IdP:** The **Identity Provider** that the user authenticates with. It manages user’s credentials and issues SAML assertions or OIDC tokens to relying parties.
*  **RP:** Acronym for **Relying Party**; a web application that relies on IdP's assertion to allow users to access restricted content (referred to as "SP" or "Service Provider" in SAML docs).
*  **Session Provider:** In the context of the underlying [DBSC specification](https://w3c.github.io/webappsec-dbsc/#session-provider), a website or service that issues and maintains a user session. In this explainer, the Session Provider in the SSO flow is referred to as the **Identity Provider (IdP)**.
*  **TEE:** Acronym for **Trusted Execution Environment**; a secure, isolated area within a computer's main processor (CPU) that protects sensitive data and code from other parts of the system.
*  **AIK:** Acronym for **Attestation Identity Key** ($IdP_\text{ak}$); an asymmetric key pair $(IdP_\text{ak-pub}, IdP_\text{ak-priv})$ used to attest that per-RP signing keys ($RP_\text{sk}$) — and, when an IdP DBSC session is established, the IdP session signing key ($IdP_\text{sk}$) — reside in the same TEE or LKH-managed secure storage.
*  **Key material:** Asymmetric key pair stored in secure hardware or storage (such as TPMs on Windows and Linux, Secure Enclave on macOS, or secure storage chosen by an enterprise LKH).
*  **LKH:** Acronym for **Local Key Helper**; an installed binary on enterprise managed devices that handles cryptographic operations and trust anchors.
*  **Non-DBSC bound session:** An IdP session that the IdP binds to the device with its own mechanism (such as a platform broker registration or an mTLS client certificate) instead of DBSC. Only the **pre-provisioned AIK in an LKH** path supports it.

Depending on how the AIK ($IdP_\text{ak}$) is provisioned and managed, this explainer defines three paths:

1. **Pre-provisioned AIK in an LKH:** An authorized LKH mapped to the IdP origin via enterprise policy uses a **pre-provisioned AIK** created at clean-room device provisioning time and registered in the IdP's enterprise device registry (used whether `Secure-Session-Registration` is sent with or without `aik_required`, or skipped altogether when the IdP maintains a non-DBSC bound session).
2. **New AIK in an LKH:** An authorized LKH mapped to the IdP origin via enterprise policy generates a **new AIK** during IdP session initialization, which the IdP trusts on first use (TOFU) when `aik_required=?1` is set in `Secure-Session-Registration`.
3. **New browser-managed AIK:** No LKH is mapped to the IdP origin, and the browser generates a **new browser-managed AIK** in the TEE during IdP session initialization, which the IdP trusts on first use (TOFU) (`aik_required=?1` in `Secure-Session-Registration`).

## Relationship to DBSC(E) and Convergence

Both **DBSC for SSO** and **DBSC(E)** address malware threats that fall outside the threat model of base DBSC by cryptographically binding sessions across parties:

*   **DBSC for SSO** originally addressed **consumer scenarios** with unmanaged devices, securing the hand-off between an Identity Provider (IdP) and a Relying Party (RP). It prevents attackers from using exfiltrated IdP authentication tokens on different devices by ensuring the RP session key is attested to reside on the same device as the IdP session, typically establishing initial trust on first use (TOFU).
*   **DBSC(E)** addressed **enterprise scenarios** with managed devices, relying on a **"clean room" device registration** where the device is pre-provisioned and trusted by the enterprise. It introduced delegation to a "Local Key Helper" (such as OS identity brokers) to enforce binding against trusted device keys.

Rather than maintaining separate specifications and browser code paths, the two designs converge into a unified flow supporting all three paths: pre-provisioned AIK in an LKH, new AIK in an LKH, and new browser-managed AIK.

## Attack vector in depth

Relying parties (RP) that adopt DBSC protect their users against cookie theft as they periodically ask for proof-of-possession in order to issue fresh authentication cookies. However, those who adopt Single Sign On (SSO) are still vulnerable to this kind of attack, even if both the RP and the Identity Provider (IdP) adopt DBSC. The vulnerability is particularly subtle when both RP and IDP implement DBSC because malware can **silently** circumvent the security measures.

In this attack, the malicious software intercepts an authentication token from the IdP and uses it to establish a new RP session.

Consequently, the session becomes tied to distinct keys, controlled by the attacker. Neither the RP nor the IdP can detect this malicious activity, as both sessions appear legitimate and are successfully bound.

This attack vector does not require any user interaction, hence can be automated in the background, and built into popular infostealers. It also does not require the infostealer to keep persistent presence on the infected user device, but
only at the time of issuing new RP authentication cookies.

The following diagram shows when the malware comes into action:

```mermaid
sequenceDiagram
autonumber
	participant  m  as  Malware
	participant  u  as  User  Agent
	participant  r  as  Relying  Party
	participant  i  as  Identity  Provider
	
	note  over  u, i: DBSC session established between UA and IdP
	
	u->>r: Signed in content
	r->>u: Redirects to IdP's endpoint
	u->>i: Sends authentication request
		note  over  u, i: Login ceremony
	i->>u: Authentication token
	
	alt Malware comes into play
		u->>m: Intercepts authentication token from the client
		m->>r: Sends authentication token to the RP
		r->>r: Verifies the authentication token
		r->>m: RP sends protected resource
			note  over  m, r: Asynchronously initiates the DBSC session registration
	end
```
Malicious software intercepts IdP's authentication token and issues a new RP session bound to its own keys, bypassing IdP's binding

## High-level design

The DBSC support for SSO authentication cryptographically links both IdP and RP keys, so that even if malware is able to trick the IdP to give the attacker an authentication token, this token becomes unusable if exfiltrated from the device that originally created the IdP session.

This is because the device will need to, at RP-session refresh time, prove possession of a signing key that is trusted by the IdP, which in case of an IdP's cookie exfiltration will not be possible.

The device creates a new signing key for every RP the user is signing in to, and the underlying IdP is responsible for making sure the key was generated in the same device that originally signed in to the IdP.

Key attestation gives remote parties the ability to attest that a particular object is loaded in the same TEE (or LKH-managed secure storage), hence proving that $RP_\text{sk}$ comes from the same device as the IdP's bound session (anchored either by $IdP_\text{sk}$ or by an existing device trust anchor in an LKH).

The following diagram shows the overall SSO authentication flow and how the key presented by the User Agent is attested to be owned by the expected device:

```mermaid
sequenceDiagram
	autonumber

	participant t as TEE / LKH
	participant u as User agent
	participant r as Relying Party
	participant i as Identity Provider

	note over u, i: Bound session already established between the user agent and the IdP<br>(via DBSC or a non-DBSC bound session).<br>UA's attestation key is trusted on first use or pre-provisioned via LKH.

	u->>r: Sign in request
	r->>u: SAML/OIDC Authn request
	u->>i: Authn request (DBSC support hinting)
    
    note  over  u, i: Browser authentication<br>(cookies, proof-of-possession, etc)
	
    i->>u: 401 Secure-Session-GenerateKey<br>(target_origin=..., challenge=..., provider_session_id optional)
	u->>t: Signing key generation
	t->>u: Return
	u->>t: Key attestation
	t->>u: Attestation claim
	u->>i: (retry 3.) Authn request<br>Secure-Session-KeyBinding=binding_statement
	i->>i: Binding statement validation
	i->>u: Authn token w/ key thumbprint + <br>DBSC support hinting
	u->>r: Authn token w/ key thumbprint + <br>DBSC support hinting
	
    note  over  u, r: DBSC session initialization ceremony
```
Overview of the Single Sign-On authentication flow.

As stated in the diagram's first note, it's expected that a bound session between the device and the IdP is previously established — either via DBSC across all three paths (**pre-provisioned AIK in an LKH**, **new AIK in an LKH**, and **new browser-managed AIK**) or, in the **pre-provisioned AIK in an LKH** path, as a non-DBSC bound session. When the IdP initializes a DBSC session, the client (browser or LKH) sends a `dbsc+aik` registration statement containing an AIK ($IdP_\text{ak-pub}$) that cryptographically ties the new IdP signing key ($IdP_\text{sk-pub}$) to the device and is subsequently used to attest per-RP signing keys; when the IdP maintains a non-DBSC bound session in the **pre-provisioned AIK in an LKH** path, it skips `Secure-Session-Registration` and uses the pre-provisioned AIK directly to attest per-RP signing keys. In the **new AIK in an LKH** and **new browser-managed AIK** paths, IdPs can further harden initial [TOFU](https://en.wikipedia.org/wiki/Trust_on_first_use) trust by requiring stronger authentication factors, such as security keys, during session initialization.

**The above high level diagram is broken down as follows:**

* **Attestation key generation:** Across the **pre-provisioned AIK in an LKH**, **new AIK in an LKH**, and **new browser-managed AIK** paths, the client (LKH or browser) uses the AIK to attest per-RP signing keys. Whenever an IdP DBSC session is initialized, the client also uses the AIK to attest the IdP session signing key in a `dbsc+aik` registration statement (so the IdP can verify $IdP_\text{ak-pub}$ against its enterprise device registry or store it on first use); in the **pre-provisioned AIK in an LKH** path, if the IdP maintains a non-DBSC bound session, `dbsc+aik` registration may be skipped.

	Mac devices do not support such an attestation capability, so an extra key pair is generated by the browser and provided to the Identity Provider (IdP) during sign-in to serve as such. This offers minimal security benefit currently as malicious software could inject its own RP key to be signed by the Secure Enclave. However, this implementation is designed for future compatibility: it can be directly replaced with a genuine Attestation Identity Key (AIK) once Apple introduces support for such a capability.

	In addition to that, this model relies on Apple's code signing capabilities, which prevents software other than the one that created a particular Secure Enclave-protected key to access (and hence use) it.

* **Sign in request:** The user navigates to an authentication-protected resource in the RP. If the user has visited that page before, generally the RP automatically redirects the user to the Identity Provider (seamless authentication), otherwise the user clicks on “Sign in With …” (interactive authentication), which generates an authentication request that is forwarded to the IdP, typically via an HTTP redirect.

* **Browser authentication:** The IdP checks the browser authentication. This can be done either via authentication cookie presence or re-validating the proof-of-possession.

* **Identity Provider asks the browser to generate a new key:** If the IdP detects a bound session for that browser when receiving the authentication request, it then returns an **HTTP 401** with the `Secure-Session-GenerateKey` header. The header indicates that either the browser or local key helper (LKH) must generate a new signing key for the underlying RP. When the IdP session is a DBSC session, the header includes `provider_session_id` identifying the IdP session whose attestation key (AIK) or LKH will be used to attest the new key; in the **pre-provisioned AIK in an LKH** path, an IdP that maintains a non-DBSC bound session may omit `provider_session_id`.

	When the browser sees the `Secure-Session-GenerateKey` header, it verifies that the user has granted third-party cookie (3PC) access (via Storage Access API) for `target_origin`, and either that `provider_session_id` matches an active in-scope IdP DBSC session or that `provider_session_id` is omitted and an authorized LKH holding a pre-provisioned AIK for the issuing request's URL is mapped to the issuing IdP origin; otherwise, it ignores the `Secure-Session-GenerateKey` header and does not reply to the Identity Provider.

	The new signing key must be tied to the Relying Party's [origin](https://developer.mozilla.org/en-US/docs/Glossary/Origin) by the browser. This serves as a protection mechanism against malicious RPs trying to *guess* unique hardware-backed identifiers. The user agent only shares the public key material with the RP that is supposed to have access to it.

	The key access control model is discussed in detail [further](#key-access-control-and-lifecycle) in this document.

* **Signing key generation:** This step relies on securely-stored keys generation, which can be either on TPMs (Windows and Linux), Secure Enclave (macOS), or secure storage chosen by an enterprise LKH. Browser-managed keys are the same as in standard DBSC. The user agent treats an LKH-based key as an opaque key handle.

* **Browser sends the key digest to the IdP:** When the browser finishes computing the binding statement, it retries the request that triggered the key generation, appending the new header `Secure-Session-KeyBinding` carrying the statement.

	This permits the SSO authentication process to continue normally.

* **Authentication tokens:** Upon a valid binding statement presented, the IdP issues its regular authentication token (SAML assertion or OIDC Tokens) to the RP, which now includes the signing key digest (or certificate fingerprint) that should be trusted by the RP. If the authentication token is legit (signed by the IdP), the RP can trust the public key (or client certificate) that matches the specified digest.

	On OIDC flows, the key digest is included in the OIDC token, which is sent via backchannel communication between the RP and the IdP.

* **RP session initialization:** RPs can issue authentication cookies bound to the key (or certificate) trusted by the IdP immediately, and then return the `Secure-Session-Registration` header to start the binding process on the User Agent side. The header must include the `provider_key` parameter to indicate the expected key digest (or certificate fingerprint).

	RPs should not issue unbound long-lived cookies, otherwise the session would not be protected.

* **Relying Party and Identity Provider DBSC support hinting:** In consumer IdP scenarios, the Relying Party should hint the Identity Provider whether it supports DBSC. This is to avoid the browser being unnecessarily asked to generate signing key and attestation statement, as the RP will very likely ignore this information if it does not support it.

	As authentication requests can be spoofed, malware can fake support absence to induce the Identity Provider not to send a trusted key digest back to the RP, which would lead the RP not to start a bound session, or fallback to standard DBSC.

	To circumvent this, the IdP should also hint the RP back in its **signed** response (in the SAML Assertion or OIDC Token), so that if the RP supports DBSC and does not get a trusted key digest (or certificate fingerprint) in the assertion, it's a strong signal that the authentication request has been tampered with.

	In Enterprise scenarios, Identity Providers can hold additional configurations in which Admins can state that a particular Relying Party supports DBSC-SSO, or even further; that the IdP should only issue an assertion if the device successfully generates a binding statement.


### Identity Provider's session initialization

Initializing the session with an Identity Provider has some extra steps in comparison to the standard DBSC. The AIK is additional information required to later attest that new RP signing keys reside in the same device that the IdP has a bound session.

Session initialization follows one of the three paths defined in [Terminology](#terminology):

1. **Pre-provisioned AIK in an LKH:** The device authenticates through an existing device trust relationship (such as an IdP-specific device binding artifact, mTLS client certificate, or platform broker registration). If the IdP establishes a DBSC session for itself, it sends `Secure-Session-Registration` (omitting `aik_required` if it only accepts a pre-provisioned AIK, or including `aik_required=?1` if it also accepts TOFU), and the LKH uses its pre-provisioned AIK to attest the new IdP signing key in a `dbsc+aik` registration statement. Alternatively, if the IdP maintains a non-DBSC bound session, establishing an IdP DBSC session is **optional**: the IdP may skip `Secure-Session-Registration` altogether and later omit `provider_session_id` in `Secure-Session-GenerateKey`, relying on the authorized LKH to resolve the pre-provisioned AIK from the issuing request's URL when attesting per-RP signing keys.
2. **New AIK in an LKH:** The IdP includes `aik_required=?1` in `Secure-Session-Registration` (indicating it accepts a TOFU AIK), and an LKH generates a new AIK and produces the `dbsc+aik` registration statement. Because the IdP has no prior record of this AIK, it trusts the key on first use (TOFU), as in the **new browser-managed AIK** path.
3. **New browser-managed AIK:** The IdP includes `aik_required=?1` in `Secure-Session-Registration`, and the browser generates a new browser-managed AIK and produces the `dbsc+aik` registration statement.

An IdP without device trust **MUST** include `aik_required=?1` in `Secure-Session-Registration`. Whether an LKH is mapped to the IdP origin then decides between the **new AIK in an LKH** and **new browser-managed AIK** paths.

When the IdP initiates DBSC session registration via `Secure-Session-Registration`, the combination of LKH presence and `aik_required` determines the resulting AIK behavior:

| LKH status | `aik_required=?1` | `aik_required` omitted |
| --- | --- | --- |
| **LKH mapped to IdP origin** | Browser delegates to LKH; LKH uses its pre-provisioned AIK (if present) or creates a new AIK, and IdP accepts either (pre-provisioned or TOFU). | Browser delegates to LKH; LKH uses its pre-provisioned AIK (if it creates a new AIK instead, the IdP may reject it). |
| **No LKH mapped to IdP origin** | Browser generates a new browser-managed AIK (**new browser-managed AIK** path); IdP accepts it via TOFU. | Standard DBSC registration without an AIK. |

The following diagram shows how a bound session is established between the User Agent and the IdP:

```mermaid
sequenceDiagram
	autonumber
	
	participant l as Local Key Helper
	participant t as Trusted Execution Environment
	participant u as User agent
	participant i as Identity Provider
	
	alt Pre-provisioned AIK in an LKH / new AIK in an LKH
		note over u, i: Sign in ceremony
		u->>i: Authenticate (device auth for pre-provisioned AIK, optional for new AIK:<br>IdP-specific device binding artifact, mTLS client certificate, platform broker registration)
  		i->>u: 200 w/ authn cookie (with Secure-Session-Registration (aik_required optional, challenge=...) if establishing a DBSC session)
  		opt IdP establishes a DBSC session (required for new AIK in an LKH, optional for non-DBSC bound sessions with pre-provisioned AIK)
			note over i, l: Background DBSC registration w/ LKH
			u->>l: Compute IdP signing key, attestation statement/sig<br>(using pre-provisioned AIK or creating a new AIK), and challenge signature
			l->>u: Return (IDPsk-pub, IDPak-pub, attStatement, attSignature, signature)
			u->>i: Post (IDPsk-pub, IDPak-pub, attStatement, attSignature, signature)
			note over i: Validate signature and attestation<br>Verify or store IDPak-pub and store IDPsk-pub
			i->>u: Bound cookies
		end
	else New browser-managed AIK
		note over u, i: Sign in ceremony
		u->>i: Authenticate
		i->>u: 200 w/ authn cookie<br>Secure-Session-Registration (aik_required=?1, challenge=...)
		note over i, t: Background DBSC registration w/ AIK
		u->>t: Compute IdP signing and attestation keys,<br>attestation statement/sig, and challenge signature
		t->>u: Return (IDPsk-pub, IDPak-pub, attStatement, attSignature, signature)
		u->>i: Post (IDPsk-pub, IDPak-pub, attStatement, attSignature, signature)
		note over i: Validate signature and attestation<br>Store IDPsk-pub and IDPak-pub
		i->>u: Bound cookies
	end
```
Identity Provider session binding flow.

Each step in the diagram is detailed below:

**Sign in ceremony:**
* **Pre-provisioned AIK in an LKH:** The User Agent authenticates the device using the selected mechanism (mTLS client certificate, platform broker registration, IdP-specific device binding artifact). Upon successful authentication, if the IdP uses DBSC for its own session, it responds with `Secure-Session-Registration`. If the IdP maintains a non-DBSC bound session, it may skip `Secure-Session-Registration` and omit the remaining IdP DBSC registration steps below.
* **New AIK in an LKH** and **new browser-managed AIK:** The sign-in ceremony proceeds normally (or with optional device authentication). Upon successful authentication, the IdP includes `aik_required=?1` in the `Secure-Session-Registration` header.

**Key generation and attestation:** When `Secure-Session-Registration` is sent, this step is performed asynchronously in the background:
* In the **pre-provisioned AIK in an LKH** and **new AIK in an LKH** paths, the browser delegates **all** cryptographic operations for the session to the LKH so that browser-managed and LKH-managed keys are never mixed on the same session: the **LKH** uses its pre-provisioned AIK or creates a new one, creates the session signing key pair $(IdP_\text{sk-pub}, IdP_\text{sk-priv})$, retains $IdP_\text{sk-priv}$ (returning an opaque key handle to the browser), signs the challenge sent by the server, and attests $IdP_\text{sk-pub}$ using that AIK. If the LKH fails or times out, the browser **MUST NOT** fall back to a browser-managed key, and the registration fails.

* In the **new browser-managed AIK** path, the browser creates both the signing key and the new browser-managed AIK in the TEE:
	1. A new signing key pair $(IdP_\text{sk-pub}, IdP_\text{sk-priv})$ is created. $IdP_\text{sk-pub}$ is used to register the IdP DBSC session.
	1. The challenge sent by the server is signed with $IdP_\text{sk-priv}$.
	1. A new browser-managed AIK $(IdP_\text{ak-pub}, IdP_\text{ak-priv})$ is created and used to create an attestation claim for $IdP_\text{sk}$.

**Registration statement:** Across all three paths (whenever an IdP DBSC session is registered), a new variant of the [DBSC proof](https://w3c.github.io/webappsec-dbsc/#format-jwt) takes place to accommodate both subject and attestation keys and cryptographically tie $IdP_\text{sk-pub}$ to $IdP_\text{ak-pub}$. It uses [nested JWT](https://www.rfc-editor.org/rfc/rfc7519#appendix-A.2) so the subject key is the payload of the encompassing attestation key, expressed in the [JWS](https://www.rfc-editor.org/rfc/rfc7515) format:

```json5
// Header
{
	"alg": "ES256",
	"typ": "dbsc+aik",
	"cty": "jwt", // Indicates nested JWT
	"jwk": { // Holds the attestation public key material.
		"kty": "EC",
		"crv": "P-256",
		"x": "...",
		"y": "..."
	}
}

// Payload
{
	"aud": "https://idp.com/reg",
	"jti": "The DBSC proof as specified at https://w3c.github.io/webappsec-dbsc/#format-jwt, a JWT in compact serialization",
	"att": { ... } // Attestation statement, a JSON object defined below.
}
```

The JWS is signed with $IdP_\text{ak-priv}$, so the `alg` parameter in its header is the **signature** algorithm of the attestation signing key ($IdP_\text{ak}$), e.g., `ES256` or `RS256` — not a digest algorithm. The hash algorithm used for hashing the challenge and computing the subject key digest is written `hash_alg(alg)` and is derived from it (e.g. SHA-256 for `ES256`/`RS256`, SHA-384 for `ES384`). The IdP MUST store `alg` with the attestation key; neither the attestation statement nor the binding statement repeats it.

The attestation statement format is defined as follows depending on `fmt`. IdP session registration and RP session binding use the same attestation construction; they differ in the subject key being certified ($IdP_\text{sk-pub}$ vs. $RP_\text{sk-pub}$), in the corresponding server challenge, and in which fields are carried on the wire — the registration statement below declares `fmt` and takes `alg` from the header of the enclosing JWS, while the [binding statement](#relying-partys-session-initialization) carries neither because by then the IdP holds both as stored session state:

For `TPM`:

```json5
{
  "fmt": "TPM",
  "stmt": "Base64URL encoded TPMS_ATTEST structure",
  "sig": "Base64URL encoded TPMT_SIGNATURE structure",
  "sub_key": "Base64URL encoded TPMT_PUBLIC structure",
  // optional: container for enterprise/LKH-specific metadata (e.g. helper_id, binding_type). Not covered by `sig`.
  "extra_claims": { ... }
}
```

For `SECURE_ENCLAVE`:

```json5
{
	"fmt": "SECURE_ENCLAVE",
	"stmt": "Base64URL encoded raw_stmt",
	"sig": "Base64URL encoded signature of raw_stmt",
	"sub_key": "Base64URL encoded SubjectPublicKeyInfo structure",
	// optional: container for enterprise/LKH-specific metadata (e.g. helper_id, binding_type). Not covered by `sig`.
	"extra_claims": { ... }
}
```

*  **fmt**: The format of the presented attestation statement (e.g., `TPM`, `SECURE_ENCLAVE`, or extensible local key helper formats such as `KEYGUARD`). The attestation format is decoupled from the host operating system. Any attestation format **MUST** ensure that the signed bytes in `stmt` cryptographically commit to both `hash(challenge, hash_alg(alg))` and `sub_key`, as both `TPM` and `SECURE_ENCLAVE` do. The IdP **MUST** store this value with the attestation key record; it is the value the [binding statement validation](#binding-statement-validation) branches on.
*  **stmt**: The attestation statement payload encoded in Base64URL:
   * If `fmt` is `TPM`, it is the [TPMS\_ATTEST](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-2-Structures-01.38.pdf#page=126) object certifying `sub_key`, generated with `qualifyingData` set to the hashed challenge `hash(challenge, hash_alg(alg))`. Hashing the challenge ensures a fixed payload size across the hardware/enclave boundary.
   * If `fmt` is `SECURE_ENCLAVE`, it is `base64url_enc(raw_stmt)` where `raw_stmt` is the concatenation of the hashed challenge and the digest of the subject key as carried in `sub_key`:

```
// pseudo-code
c := hash(challenge, hash_alg(alg)) // hashed challenge
d := hash(sub_key_bytes, hash_alg(alg)) // digest over the DER SubjectPublicKeyInfo
raw_stmt := concat(c, d)
stmt := base64url_enc(raw_stmt)
```

*  **sig**: The attestation statement signature encoded in Base64URL. If `fmt` is set to `TPM`, the format of the signature is the [TPMT\_SIGNATURE](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-2-Structures-01.38.pdf#page=144) object. If `fmt` is set to `SECURE_ENCLAVE`, then it is the ECDSA signature over `raw_stmt` signed using $IdP_\text{ak-priv}$, formatted as a raw IEEE P1363 signature ($r \parallel s$, fixed 64 bytes for P-256 / ES256 per [RFC 7518 Section 3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)), encoded in Base64URL.

	> **Platform Implementation Note (Apple platforms):** On Apple platforms, `SecKeyCreateSignature` produces an ASN.1 DER-encoded ECDSA signature (`kSecKeyAlgorithmECDSASignatureMessageX962SHA256`). Implementations (such as Chromium / User Agents) MUST convert this ASN.1 DER signature to the raw IEEE P1363 format ($r \parallel s$, fixed 64 bytes for P-256) before Base64URL encoding into `sig`.
*  **sub_key**: The Base64URL-encoded public key of the subject key being certified ($IdP_\text{sk-pub}$). The encoding is selected by `fmt`:
   * If `fmt` is `TPM`, it is the [TPMT\_PUBLIC](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-2-Structures-01.38.pdf#page=151) structure.
   * If `fmt` is `SECURE_ENCLAVE`, it is the DER-encoded `SubjectPublicKeyInfo` ([RFC 5280 Section 4.1.2.7](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7)).

	The field is required for both formats. `stmt` only ever carries a *digest* of the subject key, so without `sub_key` the IdP cannot recover the key material itself, and it cannot re-derive that digest under any other encoding.
*  **extra_claims**: (Optional) A JSON object containing enterprise-specific contextual metadata (e.g., helper identifiers or binding semantics). This property is not covered by `sig`, thus if the IdP needs to trust the values in it, their own LKH implementation should sign them together with `challenge` and `sub_key` (or their digests) to prevent replay and cross-key substitution.

**Server-side validation:** The server validates the registration statement and securely stores $(IdP_\text{sk-pub}, IdP_\text{ak-pub})$ (or, in the **pre-provisioned AIK in an LKH** path, verifies $IdP_\text{ak-pub}$ against its enterprise device registry and stores $IdP_\text{sk-pub}$). If valid, the server issues fresh (and bound) authentication cookies.

**Attestation key bypass:** Key attestation is used to generate per-RP keys and avoid re-using the same signing key as the IdP. This is mostly designed to prevent user tracking. However, under enterprise contexts, sharing the IdP key with multiple RPs might not pose a privacy concern, and should be allowed under certain circumstances (e.g. Enterprise browser policies) to increase adoption.

### Relying Party's session initialization

When starting an SSO flow, the RP should signal its DBSC support to the IdP. This prevents the IdP from unnecessarily requesting key generation if the RP doesn't support DBSC.

Since authentication requests can be tampered with (e.g., to hide DBSC support in a downgrade attack attempt), the RP should verify that the IdP's signed response confirms both its own DBSC support and the parameters received in the initial request. This allows the RP to detect if the request was modified to prevent a bound session from being established.

In Enterprise scenarios this hinting dance can be skipped entirely as Identity Providers (in general) hold additional per-RP configurations, and hence such support can be stored alongside these configurations.

Upon authentication request, the IdP instructs the User Agent to create a new key pair through an HTTP header (`Secure-Session-GenerateKey`). Once the new signing key is generated, the browser builds the binding statement and sends it to the IdP. Upon the binding statement and session validation, the IdP sends an authentication code back to the RP containing the signing key's digest that should be trusted.

The binding statement uses the same attestation construction as the registration statement described above, with the per-RP key ($RP_\text{sk-pub}$) as the certified subject key and the binding challenge from `Secure-Session-GenerateKey` as the challenge. It differs in one respect: it carries neither `alg` nor `fmt`. The registration statement carries `fmt` in the attestation statement and `alg` in its JWS header; the binding statement has neither.

Both values are established out-of-band relative to the binding statement:

* In the **pre-provisioned AIK in an LKH** path, the IdP loads them from its enterprise device registry (or session state linked to it) alongside the pre-provisioned AIK ($IdP_\text{ak-pub}$).
* In the **new AIK in an LKH** and **new browser-managed AIK** paths, they were established and signed when the new AIK was registered, so the IdP holds them in the user session state loaded alongside $IdP_\text{ak-pub}$.

Repeating them on the binding statement would make them attacker-controlled inputs that every IdP would have to remember to pin against the stored record; a missing pin passes every test a conforming browser generates and fails only under attack. Omitting them makes the stored/pinned record the sole source, preventing format-confusion attacks across all three paths.

> **Invariant:** The verification key ($IdP_\text{ak-pub}$), the algorithm `alg`, and the attestation format `fmt` MUST all come from stored state — either from the session state stored at AIK registration (**new AIK in an LKH** and **new browser-managed AIK**) or from the IdP's enterprise device registry (**pre-provisioned AIK in an LKH**). The binding statement never carries `alg` or `fmt`. Everywhere `hash_alg(alg)` appears in the binding path below, `alg` is the stored/pinned algorithm, never a value read from the statement.

This asymmetry with the registration statement is deliberate. At registration the two values are covered by the signature and, in the **new AIK in an LKH** and **new browser-managed AIK** paths, the IdP has no prior state to compare them against (whereas in the **pre-provisioned AIK in an LKH** path they are verified against the pre-provisioned AIK record in the enterprise device registry); at binding time they would be unauthenticated and fully redundant. If key transport (`x5c` or `jwk`) is ever added to the binding statement, the reasoning no longer holds and both fields must move back in, inside the signed bytes.

For `TPM`:

```json5
{
	"stmt": "Base64URL encoded TPMS_ATTEST structure",
	"sig": "Base64URL encoded TPMT_SIGNATURE structure",
	"sub_key": "Base64URL encoded TPMT_PUBLIC structure",
	"extra_claims": { // Optional: platform or broker metadata. Not covered by `sig`.
		// e.g., "helper_id", "binding_type"
	}
}
```

For `SECURE_ENCLAVE`:

```json5
{
	"stmt": "Base64URL encoded raw_stmt",
	"sig": "Base64URL encoded signature of raw_stmt",
	"sub_key": "Base64URL encoded SubjectPublicKeyInfo structure",
	"extra_claims": { // Optional: platform or broker metadata. Not covered by `sig`.
		// e.g., "helper_id", "binding_type"
	}
}
```

*  **stmt**: The attestation statement payload encoded in Base64URL:
   * If the stored `fmt` is `TPM`, it is the [TPMS\_ATTEST](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-2-Structures-01.38.pdf#page=126) structure certifying $RP_\text{sk}$, generated with `qualifyingData` set to `hash(challenge, hash_alg(alg))`.
   * If the stored `fmt` is `SECURE_ENCLAVE`, it is `base64url_enc(raw_stmt)` where `raw_stmt` is the concatenation of the hashed challenge and the digest of the subject key as carried in `sub_key`:

```
// pseudo-code
c := hash(challenge, hash_alg(alg)) // hashed challenge
d := hash(sub_key_bytes, hash_alg(alg)) // digest over the DER SubjectPublicKeyInfo
raw_stmt := concat(c, d)
stmt := base64url_enc(raw_stmt)
```

*  **sig**: The signature encoded in Base64URL:
   * If the stored `fmt` is `TPM`, it is the [TPMT\_SIGNATURE](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-2-Structures-01.38.pdf#page=144) structure defined in the TPM 2.0 specs.
   * If the stored `fmt` is `SECURE_ENCLAVE`, it is the ECDSA signature over `raw_stmt` signed using $IdP_\text{ak-priv}$, formatted as a raw IEEE P1363 signature ($r \parallel s$, fixed 64 bytes for P-256 / ES256 per [RFC 7518 Section 3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)), encoded in Base64URL. On Apple platforms, user agents MUST convert the ASN.1 DER signature from `SecKeyCreateSignature` to the raw IEEE P1363 format ($r \parallel s$, fixed 64 bytes for P-256) before Base64URL encoding into `sig`. Unlike `TPMT_SIGNATURE`, this encoding carries no algorithm identifier, so the stored AIK record is what tells the IdP how to *decode* it, not merely how to verify it.
*  **sub_key**: The Base64URL-encoded public key of the per-RP key ($RP_\text{sk-pub}$). The encoding is selected by the stored `fmt`:
   * If the stored `fmt` is `TPM`, it is the [TPMT\_PUBLIC](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-2-Structures-01.38.pdf#page=151) structure.
   * If the stored `fmt` is `SECURE_ENCLAVE`, it is the DER-encoded `SubjectPublicKeyInfo` ([RFC 5280 Section 4.1.2.7](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7)).

	The field is required for both formats. The IdP has to forward a trusted key digest to the RP (`dbsc_trusted_key_digest` in OIDC, `<dbsc:TrustedKey digest="...">` in SAML), and that digest is computed over the canonical JWK of $RP_\text{sk-pub}$ ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) — a different encoding from the one hashed into `raw_stmt`. The IdP therefore needs the key itself, not just a digest of it.
*  **extra_claims**: (Optional) A JSON object containing enterprise-specific contextual metadata (e.g. `helper_id`, `binding_type`, or attestation policies). This property is not covered by `sig`, thus if the IdP needs to trust the values in it, their own LKH implementation should sign them together with `challenge` and `sub_key` (or their digests) to prevent replay and cross-key substitution.

The following diagram shows how a new DBSC session is established between the device and the RP on top of a trusted key digest:

```mermaid
	sequenceDiagram
		autonumber

		participant t as  TEE / LKH
		participant  u  as  User  agent
		participant  r  as  Relying  Party
		participant  i  as  Identity  Provider

		u->>r: Sign in with IdP
		r->>u: HTTP 302 w/ authn request + DBSC support hint
		u->>i: GET idp.com w/ authn request + DBSC support hint + IdP cookies
		i->>u: HTTP 401<br>Secure-Session-GenerateKey (target_origin=..., challenge=..., provider_session_id optional)
		note  over  u: Generates RP key pair
		note  over  u: Computes<br>binding statement
		u->>i: (retry request on 3.) GET idp.com w/ authn request + IdP cookies<br>Secure-Session-KeyBinding=binding_statement
		note  over  i: Verifies<br>binding statement
		i->>u: HTTP 302 w/ authn token (w/ key digest + DBSC support hint)
		u->>r: GET/POST authn token (w/ key digest + DBSC support hint)
		r->>r: Stores key digest
		r->>u: 200 w/ authn cookie, response includes header to start session using a particular key<br>Secure-Session-Registration (provider_key=trusted RP-key digest, challenge=...)
		alt  Background
			u->>u: Loads RPsk-pub matching `provider_key`
			u->>t: Sign challenge with RPsk-priv
			t->>u: Signature
			u->>r: Post (RPsk-pub, signature)
			r->>r: Validates signature<br>and digest
			r->>u: Bound cookies
		end
		note  over  u, r: DBSC session established
```
DBSC session initialization with a trusted key digest

Before establishing the session, the RP should evaluate the following scenarios:

* If the Relying Party **does not** support DBSC, then it proceeds as is.
* If the Relying Party **does** support DBSC, then it should evaluate:
	* If the signed IdP response contains the **same parameters initially sent by the RP and a trusted key digest**, then it should proceed with session establishment.
	* If the signed IdP response contains the **initial parameters but lacks a trusted key**, it means that the IdP failed to assert any signing key. Detailed error messages may or may not be in the IdP response.
	* If the signed IdP response **does not contain the initial parameters**, it's a strong indicator that the authentication request has been tampered with and this can be part of a downgrade attack.

The Relying Party indicates what key should be used in the parameter `provider_key` set in the `Secure-Session-Registration` header.

Note: The [DBSC specification](https://w3c.github.io/webappsec-dbsc/) uses `provider_key` for federated sessions, together with `provider_url` and `provider_session_id`, and registration fails if one of the three is missing. For SSO, the RP sends `provider_key` without the other two, and it names the per-RP key that the user agent created for `Secure-Session-GenerateKey`.

The value for this parameter is the key digest sent by the IdP. The browser will send the public key material only if all the following criteria match:

* The RP's origin, as defined in [Key access control](#key-access-control-and-lifecycle), matches the origin indicated by the Identity Provider in the `target_origin` parameter of the `Secure-Session-GenerateKey` header.
* The `provider_key` parameter matches the underlying key digest, treated as an opaque string.

Once the existing key is sent to the RP, the session registration flow happens in the same way as the standard DBSC.

### Session refresh

RP sessions (as well as IdP sessions registered via DBSC) are standard DBSC sessions, and upon authentication cookie expiration, the User Agent performs the proof-of-possession required in the refresh process. For browser-managed keys, the User Agent signs the refresh challenge using the locally stored private key. For keys provisioned via a Native Local Key Helper (LKH), the User Agent delegates proof-of-possession signature generation to the LKH using the stored key handle. If the LKH fails to sign, the User Agent handles the error as described in [Native Local Key Helper Integration](#native-local-key-helper-integration), for both IdP (when using DBSC) and RP sessions. No additional protocol steps or backchannels are required.

### Key access control and lifecycle

When the Identity Provider instructs the User Agent to generate a new signing key via the `Secure-Session-GenerateKey` header, the User Agent stores the key material (or an opaque key handle / `KeyId` and $RP_\text{sk-pub}$ for LKH-managed keys) and associates it with the following metadata:
*  **Key Digest:** The [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) JWK Thumbprint of $RP_\text{sk-pub}$, computed with `hash_alg(alg)` of the AIK that attested the key, as in [binding statement validation](#binding-statement-validation) (computed by the browser for browser-managed keys, or computed and returned by the LKH for LKH-managed keys, and treated by the browser as an opaque string when matching `provider_key`).
*  **Target Origin:** The [origin](https://developer.mozilla.org/en-US/docs/Glossary/Origin) specified in the `target_origin` parameter, which is the RP origin.
*  **Key Provider:** Whether the key is browser- or LKH-managed. In case of the latter, which LKH owns this key, as a device can have multiple ones.

Note: Because keys are scoped to origins, distinct subdomains naturally receive distinct keys. If an RP wants to keep separate keys on the same origin, it's up to them to use separate [session IDs](https://w3c.github.io/webappsec-dbsc/#device-bound-session-session-identifier) so that browsers do not overwrite keys.

This metadata enforces a strict access control policy: the User Agent **must** only prove possession of this specific key to the Relying Party if:

1. The Relying Party identifies the key by its digest (via the `provider_key` parameter in the `Secure-Session-Registration` header).

1. The Relying Party's origin matches the stored **Target Origin**. The Relying Party's origin is the origin of the response that carries the `Secure-Session-Registration` header, i.e. of that response's URL after any redirects.

Note: The User Agent doesn't use the initiator of the request for this check. In the flow above, the initiator is the IdP when the IdP's page POSTs the authentication token to the RP, and there is no initiator when the user opens a bookmarked RP URL that redirects straight to the IdP. Checking the initiator would also let a response from another origin use the RP's key whenever a page on the RP's origin sent the request.

Note: The registration endpoint doesn't have to be same-origin with the **Target Origin**. Once the key is selected, registration follows the standard DBSC rules, which don't require this either. This is intentional: only a response from the **Target Origin** can select the key, so where the RP hosts its registration endpoint is up to the RP.

By relying on the key digest as the primary identifier, the User Agent allows multiple keys to exist for the same **Target Origin**. This prevents key collisions in scenarios where an Identity Provider manages multiple tenants or sessions for the same Relying Party, ensuring that the correct key is always selected based on the unique fingerprint provided by the RP.

Keys generated via `Secure-Session-GenerateKey` are single-use: each key can back at most one RP session. Once a registration that uses the key establishes a session, the User Agent **must** stop offering the key for `provider_key` lookups, and from then on the key follows the lifecycle of that session. A later `Secure-Session-Registration` that names the same `provider_key` fails as if no such key existed, and the IdP has to request a new key with `Secure-Session-GenerateKey`. If several registrations name the same key at the same time, at most one of them establishes a session. If a registration fails without establishing a session, the key stays available, so the RP can retry. User Agents should discard a key that no session has claimed within a short time, for example 30 minutes. A `Secure-Session-Registration` that names a discarded key fails as if no such key existed.

When a bound session is terminated or when browsing data, cookies, or credentials for the IdP or Relying Party origin are cleared by the user or per browser storage clearing policies, the User Agent deletes any browser-managed key material ($IdP_\text{sk}$ and $IdP_\text{ak}$ for an IdP session, $RP_\text{sk}$ for an RP session, or keys generated for the Relying Party origin that no session has used yet) and, for LKH-managed keys, emits a signal to the LKH to delete the associated key handle. Upon receiving this signal, the LKH **MUST** always delete per-RP signing keys ($RP_\text{sk}$) and IdP session signing keys ($IdP_\text{sk}$), while in the case of IdP session cleanup it is up to the LKH to decide whether to retain or remove the AIK ($IdP_\text{ak}$).

## Component-level design

In this section we dive deep into each of the involved components and detail what capabilities they support to enable cross-origin DBSC.

### Relying Party

Besides the [standard DBSC implementation](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials), the RP also needs to perform the following changes to support it on SSO flows:

#### SAML Assertion and OIDC Tokens

The Identity Provider shares the trusted public key's digest (for DBSC key-bound sessions) or the certificate fingerprint (for mTLS-bound sessions) and the algorithm utilized (SHA-256|384|512) with the Relying Party via either SAML Assertion or OIDC Tokens, depending on which SSO protocol the RP is using.

While DBSC primarily focuses on securely-stored- or LKH-bound keys, it also supports certificate-based binding (e.g., via mTLS) to accommodate platforms or scenarios where hardware-backed keys might not be available or as an additional layer of security. In such cases, the IdP can share the client certificate's fingerprint instead of, or in addition to, the public key digest.

Note: Sharing certificate fingerprints can pose privacy concerns as they may serve as a persistent identifier across different Relying Parties. While this is generally acceptable in enterprise scenarios where device tracking and security auditing are required, it should be carefully considered for consumer use cases.

In case of SAML, the trusted key's digest and `digest_alg` (or the certificate fingerprint and its algorithm) are returned in a `saml:Advice` tag using either `<dbsc:TrustedKey>` or `<dbsc:TrustedCertificate>`, as in the following example:

```xml
<samlp:Response>
	<saml:Assertion>
		<saml:Advice>
			<dbsc:TrustedKey xmlns:dbsc="https://www.w3.org/NS/DBSC"
				digest="nZgxCylNy7jXvn4-j0DykE-TDK4W41LTffxei29e_G0"
				digest_alg="SHA-256"/>
			<dbsc:TrustedCertificate xmlns:dbsc="https://www.w3.org/NS/DBSC"
				fingerprint="f3e9619a9d701a52701469e4f83d32847b2374e2593f66d48b788647097c234b"
				fingerprint_alg="SHA-256"/>
		</saml:Advice>
	</saml:Assertion>
</samlp:Response>
```

The XML Schema Definition for these elements is defined as follows:

```xml
<?xml version="1.0" encoding="UTF-8"?>
	<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="https://www.w3.org/NS/DBSC" xmlns:dbsc="https://www.w3.org/NS/DBSC" elementFormDefault="qualified">
		<xs:simpleType name="DigestAlgorithmType">
			<xs:restriction base="xs:string">
				<xs:enumeration value="SHA-256"/>
				<xs:enumeration value="SHA-384"/>
				<xs:enumeration value="SHA-512"/>
			</xs:restriction>
		</xs:simpleType>
		<xs:simpleType name="DigestType">
			<xs:union memberTypes="xs:base64Binary xs:string"/>
		</xs:simpleType>
		<xs:simpleType name="FingerprintType">
			<xs:union memberTypes="xs:hexBinary xs:string"/>
		</xs:simpleType>
	<xs:element name="TrustedKey">
		<xs:complexType>
			<xs:attribute name="digest" type="dbsc:DigestType" use="required">
			<!-- documentation omitted for brevity -->
			</xs:attribute>
			<xs:attribute name="digest_alg" type="dbsc:DigestAlgorithmType" use="required">
			<!-- documentation omitted for brevity -->
			</xs:attribute>
		</xs:complexType>
	</xs:element>
	<xs:element name="TrustedCertificate">
		<xs:complexType>
			<xs:attribute name="fingerprint" type="dbsc:FingerprintType" use="required">
			<!-- documentation omitted for brevity -->
			</xs:attribute>
			<xs:attribute name="fingerprint_alg" type="dbsc:DigestAlgorithmType" use="required">
			<!-- documentation omitted for brevity -->
			</xs:attribute>
		</xs:complexType>
	</xs:element>
</xs:schema>
```

Corresponding custom claims are present in the OIDC Token, as follows:

```json5
{
	"iss": "http://idp.com",
	...
	"dbsc_trusted_key_digest": "nZgxCylNy7jXvn4-j0DykE-TDK4W41LTffxei29e_G0",
	"dbsc_trusted_key_digest_alg": "SHA-256|384|512",
	"dbsc_trusted_cert_fingerprint": "f3e9619a9d701a52701469e4f83d32847b2374e2593f66d48b788647097c234b",
	"dbsc_trusted_cert_fingerprint_alg": "SHA-256|384|512"
}
```

In OIDC implementations, the Discovery Document may be updated to indicate that `dbsc_trusted_key_digest` and `dbsc_trusted_key_digest_alg` (as well as `dbsc_trusted_cert_fingerprint` and `dbsc_trusted_cert_fingerprint_alg` for certificate-bound sessions) are supported claims.

#### Key storage

As the DBSC session registration is done asynchronously, the RP needs to keep track of the trusted digest sent in the authentication token, so that when the User Agent presents its key, the RP is able to compare its digest with the trusted one.

#### DBSC session registration

In the RP's DBSC session registration, the parameter `provider_key` must be sent in the `Secure-Session-Registration` header, which tells the browser what key the RP expects. To avoid any *guessing* capabilities for malicious RPs, the User Agent only sends the key if it was assigned to the RP's origin during its creation (see [Key access control](#key-access-control-and-lifecycle)).

When the User Agent responds with the DBSC registration proof (in the `Secure-Session-Response` header as a JWS):

1. The RP extracts the public key (`jwk`) from the JWS header.
2. The RP computes the RFC 7638 JWK Thumbprint of the extracted `jwk` using the algorithm specified by the IdP (`dbsc_trusted_key_digest_alg` in OIDC or `digest_alg` in SAML).
3. The RP verifies that this computed JWK Thumbprint matches the trusted key digest received in the IdP's assertion or token (`dbsc_trusted_key_digest` in OIDC, or the `digest` attribute of `<dbsc:TrustedKey>` in SAML).
4. The RP verifies the JWS signature over the registration challenge to prove possession of the private key.

If both the JWK thumbprint verification and the signature verification succeed (or if certificate fingerprint verification succeeds for certificate-bound sessions), the RP establishes the bound session with the User Agent.

### Identity Provider

It is expected that the IdP maintains a bound session with the User Agent — either via DBSC (required in the **new AIK in an LKH** and **new browser-managed AIK** paths, and supported in the **pre-provisioned AIK in an LKH** path) or, in the **pre-provisioned AIK in an LKH** path, as a non-DBSC bound session backed by a pre-provisioned AIK (in which case the IdP DBSC session registration subsections below may be skipped). Starting from this premise, the Identity Provider should implement the following:

#### DBSC registration header
Besides the standard DBSC headers, the `Secure-Session-Registration` header can include the `aik_required` parameter. In the **new AIK in an LKH** and **new browser-managed AIK** paths, the IdP includes `aik_required=?1` so it will accept a newly created AIK on first use (TOFU). In the **pre-provisioned AIK in an LKH** path, if the IdP establishes a DBSC session, it omits `aik_required` when it only accepts a pre-provisioned AIK, or includes `aik_required=?1` when it also accepts TOFU (while still accepting a pre-provisioned AIK if the LKH has one); when maintaining a non-DBSC bound session, it skips `Secure-Session-Registration` altogether. Whenever `Secure-Session-Registration` is sent, the IdP MUST include the `challenge` parameter, because the client needs it to build the `dbsc+aik` registration statement. If `challenge` is missing, and either `aik_required` is set or an LKH is mapped to the IdP origin, the user agent ignores the `Secure-Session-Registration` header.

`aik_required` is a [boolean](https://datatracker.ietf.org/doc/html/rfc9651#name-booleans) parameter. `aik_required=?1` indicates that the IdP accepts a newly created AIK on first use (TOFU) as well as a pre-provisioned one. If the IdP omits `aik_required`, it rejects a newly created AIK. Without an LKH, the browser generates a browser-managed AIK if and only if `aik_required=?1` is set. With an LKH, the browser always delegates to it regardless of `aik_required`, and the LKH uses its pre-provisioned AIK if it has one, otherwise creates a new one.

#### Registration statement validation

The registration statement (`typ: "dbsc+aik"`) is the payload sent to the IdP when the user is signing in to it. It is composed of the following:

* IdP public signing key material - The $IdP_\text{sk-pub}$ is used to validate the challenge signature. This proves possession of the private counterpart ($IdP_\text{sk-priv}$) of the signing key.

* IdP attestation key - The $IdP_\text{ak-pub}$ is used to verify the attestation claim and subsequent per-RP binding statements.

* Attestation claim - The attestation claim cryptographically proves the relationship between $IdP_\text{sk-priv}$ and $IdP_\text{ak-priv}$. In other words, it proves they are both stored in the same TEE or LKH-managed secure storage if the platform allows it. If the platform does not have such a capability (e.g. consumer macOS without an LKH), this key just proves that both come from the same client, but they **might** not be stored in the same secure hardware.

* Challenge signature - This signature is used to prove $IdP_\text{sk-priv}$ possession, as previously mentioned.

To validate the registration statement, the IdP must do the following:

1. Verify the challenge signature using $IdP_\text{sk-pub}$.
1. If the IdP omitted `aik_required` (i.e., it only accepts a pre-provisioned AIK), verify that $IdP_\text{ak-pub}$ matches the pre-provisioned AIK of the device that authenticated during sign-in, and that `fmt` matches the format stored in that record; if either check fails, the IdP **MUST** reject the registration statement and **MUST NOT** fall back to trusting the AIK on first use. If `aik_required=?1` was set, verify $IdP_\text{ak-pub}$ and `fmt` against the authenticated device's pre-provisioned AIK record if one exists, or otherwise accept and store $IdP_\text{ak-pub}$ on first use (TOFU).
1. Verify that the `alg` header parameter of the registration JWS matches the expected algorithm of $IdP_\text{ak-pub}$.
1. Verify the signature of the registration JWS with $IdP_\text{ak-pub}$, taken from its `jwk` header parameter, using `alg` ([RFC 7515 Section 5.2](https://www.rfc-editor.org/rfc/rfc7515#section-5.2)). This signature covers `aud`, `jti` and `att`, so it ties the challenge signature and the attestation statement to the same attestation key.
1. Verify the attestation statement according to `fmt`:
	* **`SECURE_ENCLAVE`**:
		1. Decode `stmt` from Base64URL to obtain `raw_stmt`.
		1. Verify that the first half of `raw_stmt` matches `hash(challenge, hash_alg(alg))`.
		1. Decode `sub_key` from Base64URL to obtain the DER `SubjectPublicKeyInfo` of the certified key, and verify that the second half of `raw_stmt` matches `hash(sub_key_bytes, hash_alg(alg))`.
		1. Verify that $IdP_\text{sk-pub}$ matches the public key parsed from `sub_key`.
		1. Decode `sig` from Base64URL and verify that the decoded signature is exactly 64 bytes in length (raw IEEE P1363 format $r \parallel s$, with 32 bytes for $r$ and 32 bytes for $s$).
		1. Verify the signature over `raw_stmt` using $IdP_\text{ak-pub}$ (converting the 64-byte raw IEEE P1363 $r \parallel s$ signature to ASN.1 DER format if required by the server's cryptographic library).
	* **`TPM`**:
		1. Decode `stmt` as `TPMS_ATTEST` and `sig` as `TPMT_SIGNATURE`.
		1. Verify that `stmt.extraData` matches `hash(challenge, hash_alg(alg))`.
		1. Decode `sub_key` as `TPMT_PUBLIC` and verify that `stmt.certifyInfo.name` matches `nameAlg || hash(sub_key)`.
		1. Verify that $IdP_\text{sk-pub}$ matches the public key parameters extracted from `sub_key`.
		1. Verify `sig` over `stmt` using $IdP_\text{ak-pub}$ per TPM 2.0 specs.
	* **Other formats**:
		1. If the IdP does not support `fmt`, it **MUST** reject the registration statement.
		1. Otherwise, the IdP verifies `stmt`, `sig`, and `sub_key` according to that format's specification, ensuring that `sig` is valid under $IdP_\text{ak-pub}$, that the signed bytes in `stmt` commit to both `hash(challenge, hash_alg(alg))` and `sub_key`, and that $IdP_\text{sk-pub}$ matches the public key parameters extracted from `sub_key`.
1. If present, verify any contextual attributes in `extra_claims` against IdP security policy. Because `extra_claims` is not covered by `sig`, the IdP **MUST NOT** trust its values for security policy decisions unless they are cryptographically authenticated (e.g., covered by the format's signed bytes or an LKH signature that also covers `challenge` and `sub_key` or their digests).

#### Public and attestation keys storage

When an IdP uses DBSC for its own sessions, it stores the session public key ($IdP_\text{sk-pub}$) as in standard DBSC. In addition, the AIK ($IdP_\text{ak-pub}$, along with its algorithm `alg` and attestation format `fmt`) must be stored in association with the user session (or, in the **pre-provisioned AIK in an LKH** path — whether using an IdP DBSC session or a non-DBSC bound session — resolved from or linked to the verified pre-provisioned AIK record in the enterprise device registry) so the IdP can validate subsequent per-RP binding statements.

#### User consent for key sharing

As stated in the high-level design section, the per-RP key is 1P data from the RP's perspective. As the IdP is a third-party, the User Agent only shares the RP's key digest with the IdP under explicit user consent via [Storage Access API](https://developer.mozilla.org/en-US/docs/Web/API/Storage_Access_API).

#### DBSC Key generation header

The `Secure-Session-GenerateKey` is a new HTTP header that instructs the User Agent how to generate a key for a given Relying Party. It is a Structured Field List with a single member, an [Inner List](https://datatracker.ietf.org/doc/html/rfc9651#name-inner-lists) of [Tokens](https://datatracker.ietf.org/doc/html/rfc9651#name-tokens) representing the acceptable cryptographic algorithms for the new key (e.g., `(ES256 RS256)`). The Inner List carries the following parameters:

* A [string](https://datatracker.ietf.org/doc/html/rfc9651#name-strings) parameter called `target_origin`, which is the serialized secure origin of the RP performing the sign in operation (e.g., `https://relyingparty.com`). The User Agent **must** only use this key for a session registration started by a response from the origin indicated by this parameter (see [Key access control](#key-access-control-and-lifecycle)).

* A [string](https://datatracker.ietf.org/doc/html/rfc9651#name-strings) parameter `challenge`, which is a replay-resistant challenge used to prove the private key possession.

* An optional [sf-parameter](https://datatracker.ietf.org/doc/html/rfc9651#name-parameters) whose key is `provider_session_id`, and whose value is an [sf-string](https://datatracker.ietf.org/doc/html/rfc9651#name-strings), identifying the Identity Provider's bound DBSC session:

	* **IdP with a DBSC session (required in the *new AIK in an LKH* and *new browser-managed AIK* paths, and used in the *pre-provisioned AIK in an LKH* path when an IdP DBSC session was registered):** Because an IdP domain may maintain multiple concurrent active DBSC sessions, `provider_session_id` disambiguates which session the request belongs to. The User Agent looks up the active session keyed by the registrable domain of the issuing request's URL and `provider_session_id`, verifies that the issuing request's URL is in scope of that session, and uses it to locate the key provider recorded for that session at registration (either the session's browser-managed AIK or the authorized Local Key Helper still mapped to that IdP origin). If no active session matches, the issuing request is not in scope of that session, or the session's recorded key provider is no longer available, the User Agent ignores the `Secure-Session-GenerateKey` header and does not reply to the Identity Provider.

	* **IdP with a non-DBSC bound session (supported only in the *pre-provisioned AIK in an LKH* path):** The IdP omits `provider_session_id`. In this case, the User Agent verifies that an authorized Local Key Helper is mapped to the issuing request's origin (the IdP origin) via enterprise policy and delegates key creation and attestation to that helper, passing the issuing request's URL so the helper can resolve the pre-provisioned AIK associated with that IdP origin or tenant. If no authorized LKH is mapped to the IdP origin, or if the LKH cannot find a pre-provisioned AIK for the issuing request's URL (or fails or times out), the User Agent ignores the `Secure-Session-GenerateKey` header and does not reply to the Identity Provider.

Examples:
When the IdP has an active DBSC session:
```http
Secure-Session-GenerateKey: (ES256 RS256); target_origin="https://relyingparty.com"; challenge="..."; provider_session_id="..."
```
When the IdP maintains a non-DBSC bound session (**pre-provisioned AIK in an LKH**):
```http
Secure-Session-GenerateKey: (ES256 RS256); target_origin="https://relyingparty.com"; challenge="..."
```

#### Binding statement validation

The binding statement validation is done as follows:

1. Verify that the provided `challenge` is not expired and has not been reutilized.
1. Load the AIK verification key ($IdP_\text{ak-pub}$), its algorithm `alg`, and its attestation format `fmt`:
	* **Pre-provisioned AIK in an LKH:** Retrieve the pre-provisioned AIK ($IdP_\text{ak-pub}$), `alg`, and `fmt` from the IdP's enterprise device registry (or session state linked to it). If the IdP omitted `provider_session_id`, it **MUST** use the record of the device authenticated by the non-DBSC bound session on this request.
	* **New AIK in an LKH** and **new browser-managed AIK:** Retrieve $IdP_\text{ak-pub}$, `alg`, and `fmt` stored for the user session during initial `Secure-Session-Registration`.

	The binding statement does not carry `alg` or `fmt`; an implementation that reads either from the statement reintroduces a format-confusion attack across all three paths, because a genuine TPM attestation key can sign the arbitrary byte string a `SECURE_ENCLAVE` statement consists of.
1. Verify the attestation statement based on the **stored** `fmt`:
	* **`SECURE_ENCLAVE`**:
		1. Decode `stmt` from Base64URL to obtain `raw_stmt`.
		1. Verify that the first half of `raw_stmt` matches `hash(challenge, hash_alg(alg))`.
		1. Decode `sig` from Base64URL and verify that the decoded signature is exactly 64 bytes in length (raw IEEE P1363 format $r \parallel s$, fixed 64 bytes for P-256 / ES256).
		1. Verify the signature over `raw_stmt` using the loaded $IdP_\text{ak-pub}$ (converting the IEEE P1363 signature to ASN.1 DER format if required by the cryptographic verification library).
		1. Decode `sub_key` from Base64URL to obtain the DER `SubjectPublicKeyInfo` of $RP_\text{sk-pub}$, and verify that the second half of `raw_stmt` matches `hash(sub_key_bytes, hash_alg(alg))`. This is what ties the signed statement to the key the IdP is about to vouch for.
		1. Parse the public key from `sub_key`, construct its canonical JWK representation per RFC 7638, compute its digest using `hash_alg(alg)`, and Base64URL-encode the result to produce the RFC 7638 JWK Thumbprint to include in the authentication token forwarded to the RP (as `dbsc_trusted_key_digest` in OIDC tokens or in `<dbsc:TrustedKey digest="...">` in SAML assertions).

		> **Note:** the digest inside `raw_stmt` is *not* a JWK Thumbprint and MUST NOT be forwarded as one. It is taken over the DER `SubjectPublicKeyInfo`, whereas the RFC 7638 thumbprint is taken over the canonical JWK; the two produce different byte strings for the same key. The RP recomputes the thumbprint from the JWK it registers with DBSC, so an IdP that re-encodes the `raw_stmt` digest emits a value the RP can never match.
	* **`TPM`**:
		1. Decode `stmt` as `TPMS_ATTEST` and `sig` as `TPMT_SIGNATURE`.
		1. Verify that `stmt.extraData` matches `hash(challenge, hash_alg(alg))`.
		1. Decode `sub_key` as `TPMT_PUBLIC` and verify that `stmt.certifyInfo.name` matches `nameAlg || hash(sub_key)`.
		1. Verify `sig` over `stmt` using the loaded $IdP_\text{ak-pub}$ per TPM 2.0 specs.
		1. Extract the public key parameters from `sub_key` (`TPMT_PUBLIC`), construct its canonical JWK representation per RFC 7638, compute its digest using `hash_alg(alg)`, and Base64URL-encode the result to produce the RFC 7638 JWK Thumbprint to include in the authentication token forwarded to the RP (as `dbsc_trusted_key_digest` in OIDC tokens or in `<dbsc:TrustedKey digest="...">` in SAML assertions).
	* **Other formats**:
		1. If the IdP does not support the stored `fmt`, it **MUST** reject the binding statement.
		1. Otherwise, the IdP verifies `stmt`, `sig`, and `sub_key` according to that format's specification, ensuring that `sig` is valid under the loaded $IdP_\text{ak-pub}$ and that the signed bytes in `stmt` commit to both `hash(challenge, hash_alg(alg))` and `sub_key`.
		1. Extract the public key parameters from `sub_key`, construct its canonical JWK representation per RFC 7638, compute its digest using `hash_alg(alg)`, and Base64URL-encode the result to produce the RFC 7638 JWK Thumbprint to include in the authentication token forwarded to the RP (as `dbsc_trusted_key_digest` in OIDC tokens or in `<dbsc:TrustedKey digest="...">` in SAML assertions).
1. If present, verify any contextual attributes in `extra_claims` against IdP security policy (e.g., verifying expected helper identifiers or clean-room binding semantics). Because `extra_claims` is not covered by `sig`, the IdP **MUST NOT** trust its values for security policy decisions unless they are cryptographically authenticated (e.g., covered by the format's signed bytes or an LKH signature that also covers `challenge` and `sub_key` or their digests).

#### SAML Assertions and OIDC tokens

The SAML assertion or OIDC token returned to the User Agent after a successful login must contain both the trusted key digest (or certificate fingerprint) and the algorithm used (SHA-256, 384, or 512) in the fields indicated in this section.

### User agent

There are a few capabilities that the browser must provide in order to support DBSC in SSO authentication flows, which are described as follows.

#### Identity Provider registration statement

When signing in to an IdP that initiates DBSC session registration via `Secure-Session-Registration`, in the **pre-provisioned AIK in an LKH** and **new AIK in an LKH** paths, the User Agent delegates all registration cryptographic operations to the LKH so that browser-managed and LKH-managed keys are never mixed: uses its pre-provisioned AIK if it has one, otherwise creates a new one, generates the session key, signs the challenge, and attests the session key to produce a `dbsc+aik` registration statement. If the LKH fails or times out, the User Agent **MUST NOT** fall back to a browser-managed key, and the registration fails. (In the **pre-provisioned AIK in an LKH** path, if the IdP maintains a non-DBSC bound session and omits `Secure-Session-Registration`, no registration statement is generated.)

When no LKH is mapped to the IdP origin and `aik_required=?1` is set (the **new browser-managed AIK** path), the User Agent provides the session key, the challenge signature, and a new browser-managed AIK along with its attestation statement and signature; if `aik_required` is omitted, it performs standard DBSC registration without an AIK. Whenever an IdP DBSC session is registered, the User Agent records the key provider (whether the session is browser-managed or managed by a specific LKH) with the IdP session and continues using that provider for the lifetime of the session.

In the **new browser-managed AIK** path, the registration statement is built as follows:

1. Browser computes a new session key ($IdP_\text{sk-pub}, IdP_\text{sk-priv}$) for the IdP.
1. Browser signs the challenge sent in the `Secure-Session-Registration` header using $IdP_\text{sk-priv}$.
1. Browser computes a new attestation key ($IdP_\text{ak-pub}, IdP_\text{ak-priv}$) for the IdP.
	* The attestation key should be keyed by the (IdP’s domain, session ID) pair, where the IdP's domain is the registrable domain as stated in the [DBSC session store specification](https://w3c.github.io/webappsec-dbsc/#framework-session-store).
1. Browser computes the attestation claim (`stmt`):
	* For `TPM`: Browser encodes $IdP_\text{sk-pub}$ as `TPMT_PUBLIC`, computes `qualifyingData = hash(challenge, hash_alg(alg))`, and invokes `TPM2_Certify` to produce `TPMS_ATTEST`.
	* For `SECURE_ENCLAVE`: Browser encodes $IdP_\text{sk-pub}$ as a DER `SubjectPublicKeyInfo`, computes `raw_stmt = concat(hash(challenge, hash_alg(alg)), hash(sub_key_bytes, hash_alg(alg)))` and Base64URL-encodes it into `stmt`.
1. Browser computes the attestation signature (`sig`) using $IdP_\text{ak-priv}$. If `fmt` is `SECURE_ENCLAVE`, the signature MUST be formatted as a raw IEEE P1363 ECDSA signature ($r \parallel s$, fixed 64 bytes for P-256 / ES256 per RFC 7518 Section 3.4), converting from ASN.1 DER if generated via Apple's `SecKeyCreateSignature`.
1. Browser includes the certified public key as `sub_key`, Base64URL-encoded: `TPMT_PUBLIC` for `TPM`, DER `SubjectPublicKeyInfo` for `SECURE_ENCLAVE`.

The response is then encoded in the format of a DBSC proof and sent to the server.

#### Delegated key generation

The User Agent creates a new key pair when instructed by the Identity Provider via the `Secure-Session-GenerateKey` header.

The User Agent only creates such a key if and only if:
1. The user has granted 3PC (via Storage Access API) for the `target_origin` sent in the `Secure-Session-GenerateKey` header; and
2. Either:
	* **`provider_session_id` is present:** A valid Identity Provider DBSC session keyed by the registrable domain of the issuing request's URL and `provider_session_id` is found, the issuing request's URL is in scope of that session, the issuing request would be allowed to set at least one of that session's bound cookies, and depending on the session's path:
		* **Pre-provisioned AIK in an LKH** or **new AIK in an LKH:** The IdP session was registered through an authorized Local Key Helper, and that helper is still mapped to the issuing IdP origin; or
		* **New browser-managed AIK:** The IdP session was registered with a browser-managed AIK, and the browser still holds that AIK.
	* **`provider_session_id` is omitted (*pre-provisioned AIK in an LKH* with a non-DBSC bound session):** An authorized Local Key Helper is mapped to the issuing request's origin (the IdP origin) via enterprise policy, and that helper holds a pre-provisioned AIK associated with the issuing request's URL.

Otherwise, the User Agent ignores the `Secure-Session-GenerateKey` header and does not reply to the Identity Provider.

The User Agent may also skip `Secure-Session-GenerateKey` to prevent denial of service for the user, for example if the Identity Provider is requesting excessive TPM operations. In that case it ignores the header and does not reply to the Identity Provider. This matches the W3C DBSC [send a request](https://w3c.github.io/webappsec-dbsc/#algo-session-request) steps, under which the User Agent may skip a `Secure-Session-Registration` request, including one with `aik_required`, for the same reason.

As the key needs to be generated while the user is signing in to the Relying Party, this operation must be done synchronously. However, as TEE key generation is generally slow (might take up to 1s to finish), this can lead to bad user experience due to considerable latency added to the sign in flow.

To overcome this issue, in the **new browser-managed AIK** path, browsers are expected to pre-generate keys as soon as the IdP's session is established. In the **pre-provisioned AIK in an LKH** and **new AIK in an LKH** paths, LKHs can manage pre-generated key pools or leverage hardware-accelerated platform storage to minimize sign-in latency.

##### Native Local Key Helper Integration

In enterprise scenarios where devices are managed and enrolled in corporate device management (MDM), browsers can delegate key generation, attestation, and signature operations to an installed binary provided by the IdP or a third party acting as the Local Key Helper. The LKH can interact with platform brokers such as:
* **Windows:** Web Account Manager (WAM) and CloudAP plugins.
* **macOS / iOS:** Enterprise SSO extensions (`ASAuthorizationProviderExtension`).
* **Android:** Account Authenticator and Keystore brokers.
* **ChromeOS:** Verified Access and enterprise platform keys.

These brokers can hold hardware-backed pre-provisioned AIKs (or generate new AIKs) and understand platform-specific routing rules (e.g. via Apple's extensible SSO configuration, Windows CloudAP registration, or enterprise policies).

When a user authenticates against an IdP configured to use an LKH, the key lifecycle operates as follows:

1. **Key Generation and Attestation:** The User Agent routes the key generation request directly through the platform LKH. The LKH generates a securely stored per-RP key ($RP_\text{sk}$), attests co-residency using the session's pre-provisioned AIK or new AIK (or, when `provider_session_id` is omitted for a non-DBSC bound session, using the pre-provisioned AIK resolved from the issuing request's URL), and returns the binding statement (including `sub_key` and any optional broker metadata in `extra_claims`) together with $RP_\text{sk-pub}$, its LKH-computed key digest (treated by the browser as an opaque string), and an opaque key handle / `KeyId` to the browser. If this operation fails, times out, or cannot locate a matching AIK, the User Agent **MUST NOT** fall back to a browser-managed key, as it would not match the IdP's stored AIK record.
2. **Signature Generation:** Because the private key material resides in secure storage chosen by the LKH (such as a TPM or Secure Enclave), the browser does not access $IdP_\text{sk-priv}$ or $RP_\text{sk-priv}$ directly. Instead, when producing the proof for the RP's `Secure-Session-Registration` or signing periodic IdP or RP session refresh requests, the User Agent delegates signature creation to the platform LKH using the stored key handle. If signing fails during a session refresh, a transient error (e.g., a timeout or temporary helper unavailability) skips that refresh attempt, whereas a permanent error (e.g., an unrecognized or invalidated key handle) terminates the bound session.
3. **Key Deletion:** When an IdP or RP session is terminated or the user clears browsing data or cookies for the IdP or Relying Party origin, the User Agent emits a signal to the LKH to delete the associated key handle. For RP session cleanup, the LKH **MUST** always delete the per-RP signing key ($RP_\text{sk}$). For IdP session cleanup, the LKH deletes the IdP session signing key ($IdP_\text{sk}$), while it is up to the LKH to decide whether to retain or remove the AIK ($IdP_\text{ak}$). Even if the LKH is unreachable or fails to complete the deletion, the User Agent **MUST** still discard its stored key handle and remove the bound session.

Because the browser selects the helper from the administrator's mapping described below, helper selection does not need dedicated protocol negotiation.

An LKH is considered **authorized** for an IdP origin only when the device administrator (via enterprise policy or MDM configuration) explicitly maps that IdP origin to the helper. The browser **MUST** use only the helper mapped to the requesting IdP origin and ignore any other helper registered on the OS, preventing malware from installing a rogue helper to create per-RP keys and binding statements; conversely, a helper only provisions keys when requested by an IdP origin mapped to it (while subsequent RP proof-of-possession signing and key deletion route through the **Key Provider** and key handle recorded by the browser at key creation, so Relying Party origins do not need to be mapped in enterprise policy). Because this mapping is provisioned out-of-band rather than negotiated via HTTP headers, sites cannot probe which helpers are installed on the device.

#### Identity Provider binding statement

When signing in to Relying Parties, the Identity Provider needs to assert that the RP key comes from the same device as originally signed in to the IdP.
This is done as follows:
1. Browser verifies that the user has granted 3PC access (via Storage Access API) for the `target_origin` specified in the `Secure-Session-GenerateKey` header; otherwise, the browser ignores the `Secure-Session-GenerateKey` header and does not reply to the Identity Provider.
1. Depending on whether `provider_session_id` is included in the `Secure-Session-GenerateKey` header:
	* **`provider_session_id` is present:**
		1. Browser looks up the IdP session keyed by the registrable domain of the issuing request's URL and the `provider_session_id` parameter from the `Secure-Session-GenerateKey` header. The browser then verifies that the issuing request's URL is [in scope](https://w3c.github.io/webappsec-dbsc/#algo-url-in-scope) of that session, so an origin-scoped IdP session (`include_site: false`) can only be used by the origin it was registered for, and that the issuing request would be allowed to set at least one of the session's bound cookies, as for `Secure-Session-Challenge`. The 3PC check above only covers the Identity Provider's cookie access on `target_origin`; this check covers the issuing request itself, for example when it doesn't store cookies or its `SameSite` context doesn't allow the bound cookies. If no session matches `provider_session_id`, the issuing request is not in scope of that session, or it could not set any of the session's bound cookies, the browser ignores the `Secure-Session-GenerateKey` header and does not reply to the Identity Provider.
		1. Depending on the mutually exclusive path established for that session:
			* **Pre-provisioned AIK in an LKH** or **new AIK in an LKH:** If the IdP session was registered through an authorized Local Key Helper and that helper is still mapped to the issuing request's origin (the IdP origin):
				1. Browser delegates key creation and attestation to the platform LKH, passing the challenge, the algorithm list from `Secure-Session-GenerateKey`, the RP target origin, the issuing request's URL, and the key handle of the IdP session that `provider_session_id` identifies.
				2. The platform LKH generates $RP_\text{sk}$, attests it using the $IdP_\text{ak-priv}$ associated with that IdP session, and returns `sub_key`, `stmt`, `sig`, any `extra_claims`, together with $RP_\text{sk-pub}$, its LKH-computed key digest (stored by the browser as an opaque string to match `provider_key` later), and an opaque key handle for $RP_\text{sk}$. If the LKH cannot locate the session's AIK, fails, or times out, the browser **MUST NOT** fall back to a browser-managed key, aborts the operation, and does not reply to the Identity Provider.
			* **New browser-managed AIK:** If the IdP session was registered with a browser-managed AIK and the browser still holds that AIK:
				1. Browser generates the per-RP key pair ($RP_\text{sk-pub}, RP_\text{sk-priv}$).
				1. Browser computes the attestation statement (`stmt`):
					* For `TPM`: Browser encodes $RP_\text{sk-pub}$ as `TPMT_PUBLIC`, computes `qualifyingData = hash(challenge, hash_alg(alg))`, and invokes `TPM2_Certify` to produce `TPMS_ATTEST`.
					* For `SECURE_ENCLAVE`: Browser encodes $RP_\text{sk-pub}$ as a DER `SubjectPublicKeyInfo`, computes `raw_stmt = concat(hash(challenge, hash_alg(alg)), hash(sub_key_bytes, hash_alg(alg)))` and Base64URL-encodes it into `stmt`.
				1. Browser computes the attestation signature (`sig`) using $IdP_\text{ak-priv}$. If `fmt` is `SECURE_ENCLAVE`, the signature MUST be formatted as a raw IEEE P1363 ECDSA signature ($r \parallel s$, fixed 64 bytes for P-256 / ES256 per RFC 7518 Section 3.4), converting from ASN.1 DER if generated via Apple's `SecKeyCreateSignature`.
				1. Browser includes the certified public key as `sub_key`, Base64URL-encoded: `TPMT_PUBLIC` for `TPM`, DER `SubjectPublicKeyInfo` for `SECURE_ENCLAVE`.
			* Otherwise, the browser ignores the `Secure-Session-GenerateKey` header and does not reply to the Identity Provider.
	* **`provider_session_id` is omitted (*pre-provisioned AIK in an LKH* with a non-DBSC bound session):**
		1. Browser verifies that an authorized Local Key Helper is mapped to the issuing request's origin (the IdP origin) via enterprise policy; otherwise, the browser ignores the `Secure-Session-GenerateKey` header and does not reply to the Identity Provider.
		1. Browser delegates key creation and attestation to the authorized platform LKH, passing the challenge, the algorithm list from `Secure-Session-GenerateKey`, the RP target origin, and the issuing request's URL.
		1. The platform LKH resolves the pre-provisioned AIK ($IdP_\text{ak-priv}$), format, and algorithm associated with the issuing request's URL, generates $RP_\text{sk}$, attests it using $IdP_\text{ak-priv}$, and returns `sub_key`, `stmt`, `sig`, any `extra_claims`, together with $RP_\text{sk-pub}$, its LKH-computed key digest (RFC 7638 JWK Thumbprint, stored by the browser as an opaque string to match `provider_key` later), and an opaque key handle for $RP_\text{sk}$. If the LKH cannot find a pre-provisioned AIK associated with the issuing request's URL, fails, or times out, the browser **MUST NOT** fall back to a browser-managed key, aborts the operation, and does not reply to the Identity Provider.

The resulting binding statement JSON object is Base64URL-encoded without padding and sent to the Identity Provider in the `Secure-Session-KeyBinding` header when retrying the authentication request. The header value is that string as is, not a Structured Field.

Once this binding statement is verified, the IdP can then issue an authentication token to be redirected to the RP.

#### Relying Party's session initialization

The Relying Party sends the `Secure-Session-Registration` header as it would in a standard DBSC session. However, in SSO cases, this header holds the parameter `provider_key`, which tells the User Agent which key the RP expects. If a key with the specified digest exists, its **Target Origin** matches the origin of the response carrying this header, and no other session uses it yet, the User Agent uses it to establish the new session (keys are [single-use](#key-access-control-and-lifecycle)). From this point, the DBSC session initialization happens as usual.

## Alternatives Considered

### Relayed refreshes

Instead of creating per-RP keys and letting each relying party handle its own cryptographic operations, we considered relaying the session refreshes to the Identity Provider. However, this would impose availability requirements for IdPs, as they would need to be online in order to keep RP's users signed in.

### IdP's key sharing

A “key sharing” approach was also extensively evaluated, so the IdP dependency could be avoided and RPs would be also able to perform the proof-of-possession on their own (as they do in the current design). The approach, however, imposes a major privacy concern: a device-identifiable key would be shared across multiple RPs, allowing them not only tracking user navigation, but also correlating users sharing the same device.

Trusted Platform Modules (TPM) support creating different keys for different RPs, and attesting that their private material is present in the same device. Yet, Apple's Secure Enclave doesn't provide such capabilities, which leads to the single-shared-key approach only.

### Sync vs Async key generation

As the standard DBSC session registration (and hence key creation) happens asynchronously, we considered not changing this for SSO support. However, the current SSO protocols (SAML and OIDC) happen synchronously through a few HTTP redirects.

Keeping the key generation asynchronous would imply new RP <-> IDP communication (polling) to check when a new key is generated and verified by the IdP.

## Privacy considerations

The DBSC specification states that the protocol's goal is [not to introduce new user tracking surfaces](https://w3c.github.io/webappsec-dbsc/#privacy-considerations).

The SSO implementation of the protocol follows the same principle, so users have total control over when and to whom their keys can be shared with. In the **new browser-managed AIK** path, all keys ($IdP_\text{sk}$, $IdP_\text{ak}$, and $RP_\text{sk}$) are resettable and do not permanently identify the user's hardware, as they have the same lifespan as regular cookies. In the **pre-provisioned AIK in an LKH** and **new AIK in an LKH** paths, per-RP signing keys ($RP_\text{sk}$) and IdP session signing keys ($IdP_\text{sk}$) likewise follow the session lifecycle and are deleted upon session or cookie cleanup, whereas the LKH may retain the AIK ($IdP_\text{ak}$) across sessions (for example, when using a pre-provisioned AIK as a managed device identifier). Because the AIK is only ever presented to the IdP origins explicitly mapped to that LKH by enterprise policy and each RP still receives a distinct, resettable $RP_\text{sk}$, Relying Parties cannot use the AIK to track or correlate the user across origins.
