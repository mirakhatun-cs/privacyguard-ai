
# PrivacyGuard AI

PrivacyGuard AI is a web-based agent prototype for reviewing privacy and security evidence from Android health apps. It brings together app discovery, static-analysis findings, a deterministic permission policy, an AI-generated explanation, and a record of the user's review decisions.

I started this project after working on Android health-app privacy research at Kent State University. Static-analysis tools can identify permissions and third-party libraries, but their output often needs interpretation. I wanted to explore how an agent could organize that evidence and explain it without treating every warning as proof of harmful behavior.

The goal is to help someone understand what was observed, what remains uncertain, and what they can choose to review. PrivacyGuard AI does not change Android permissions on a phone.

## What the prototype does

- Searches for Android apps and retrieves available Google Play listing information.
- Collects store evidence and, for supported apps, loads a local APK static-analysis report.
- Extracts permission observations and recognized SDK signatures from the available evidence.
- Uses a deterministic policy engine to produce "ALLOW", "REVIEW", or "DENY" assessments based on the evidence and policy supplied.
- Generates a plain-language briefing using Firebase AI Logic, with local inference preferred and cloud fallback requiring explicit authorization.
- Lets a user review individual permission assessments; supported choices are recorded by the backend in an audit log.
- Exports a JSON report with evidence IDs, decisions, source limitations, and inference metadata.

The policy engine makes the permission assessments. The language model is used for explanations, not for overriding the policy engine's decisions.

## How the pieces fit together

```text
agent/                  Evidence validation, scan adapter, policy decisions, orchestrator
backend/                FastAPI endpoints and discovery/static-analysis utilities
frontend/               React + TypeScript interface and Firebase AI Logic integration
security/               Tool-request authorization gateway and audit logging
tests/                  Agent, policy, gateway, and API tests
backend/tests/          Discovery and backend tests
```

The application workflow starts with an app search. The backend retrieves available listing evidence and checks whether a supported local scan exists. The scan adapter converts manifest findings into evidence records; the orchestrator sends those records to the deterministic decision engine. The frontend displays the assessments alongside evidence IDs and requests a separate AI explanation. A user can then record review decisions and export the result.

A store-only app can still show its evidence metadata even when no local APK report is available. It should not be presented as having completed a static scan.

## Agent and security design

`agent/orchestrator.py` coordinates evidence evaluation, policy decisions, and access to the authorization and audit components. `security/gateway.py` is a **tool-request authorization layer**, not a tool executor or a complete security sandbox.

The gateway accepts only named requests with the exact expected string parameters:

| Tool | Required parameter |
| --- | --- |
| `discover_app` | `app_query` |
| `get_app_metadata` | `package_id` |
| `analyze_permissions` | `report_id` |
| `analyze_sdks` | `report_id` |
| `generate_privacy_report` | `report_id` |
| `cloud_inference` | `prompt` |

It rejects unknown tools, missing or extra parameters, non-string values, empty values, and values longer than 2,048 characters.

Cloud tool requests are denied without cloud authorization. In the current gateway implementation, even an authorized `cloud_inference` request is denied until a separate data-classification approval mechanism exists.

The orchestrator's `authorize_tool()` method runs a gateway check and records the outcome in the audit log.

**Not every operation is routed through that method.** For example, `evaluate_scan_report()` evaluates validated scan findings directly, and the frontend Firebase integration has its own explicit cloud-consent check. The gateway should therefore not be understood as enforcing every operation in the application.

The main threats considered in this prototype are:

- Untrusted app metadata.
- Prompt-injection instructions hidden in third-party text.
- Unauthorized tool requests.
- Fabricated evidence references.
- Attempts to treat an AI explanation as permission to change a policy decision.

The current controls include a tool allowlist, parameter checks, evidence validation, and deterministic policy decisions.

These are partial defenses. The prototype does not claim a complete prompt-injection defense or end-to-end enforcement of gateway mediation.

## Firebase hybrid AI

The Firebase integration is in `frontend/src/firebase/hybridAI.ts`. It uses Firebase AI Logic (`firebase/ai`) with `GoogleAIBackend` and calls `generateContent()` at runtime to produce the briefing.

Two modes are configured:

**Default: `InferenceMode.ONLY_ON_DEVICE`**

The dashboard requests on-device generation and does not authorize cloud fallback.

**User-authorized: `InferenceMode.PREFER_ON_DEVICE`**

If the user explicitly enables cloud fallback, the SDK may use cloud inference when on-device inference is unavailable.

The result records:

- Requested inference mode.
- SDK-reported inference source.
- Inference latency.
- Whether cloud use was authorized.
- Whether the inference location was independently verified.

An SDK response reporting `ON_DEVICE` is not cryptographic proof of hardware-local execution. The exported report explicitly labels this distinction.

On-device inference depends on a compatible browser and an available local model. Browser requirements and model availability can change, so I recommend checking the current browser and Firebase documentation when setting up a demo.

### Firebase configuration

Create `frontend/.env.local` with your own Firebase web app configuration:

```dotenv
VITE_FIREBASE_API_KEY=
VITE_FIREBASE_AUTH_DOMAIN=
VITE_FIREBASE_PROJECT_ID=
VITE_FIREBASE_STORAGE_BUCKET=
VITE_FIREBASE_MESSAGING_SENDER_ID=
VITE_FIREBASE_APP_ID=
VITE_RECAPTCHA_SITE_KEY=

# Optional for localhost development only:
# VITE_APPCHECK_DEBUG_TOKEN=
```

`VITE_RECAPTCHA_SITE_KEY` is required by the code in production mode. When provided, the app initializes Firebase App Check using reCAPTCHA v3.

A local App Check debug token can be enabled for localhost development. The token should be registered for the development environment and should not be committed to GitHub.

App Check initialization in code does not automatically prove that enforcement is enabled for every Firebase resource in the Firebase console.

Vite exposes variables beginning with `VITE_` to browser code. Private server credentials should not be placed in these variables, and `.env.local` should not be committed.

A separate `.env.example` file with placeholder values can be used to document the required configuration.

## Demo evidence: BetterHelp

The main end-to-end demo uses BetterHelp (`com.betterhelp`).

It combines Google Play metadata with a historical static scan of an APK labeled **version 3.04**.

During testing, the Play listing reported **version 3.11**. This means the scan findings may not describe the current release.

The APK was obtained from APKPure, a third-party mirror.

Its recorded file SHA-256 is:

```text
59935edb4bcb3971291d42cadf91db07445b274a5819fa76ccdb2bdb92190bb5
```

The signing certificate has not been independently verified against an official publisher reference, and the APK itself is not distributed in this repository.

The scan contains 26 requested manifest permission entries, including Google and application-specific entries. Of these, 22 are mapped to the permission-policy observations shown in the demo.

With the available evidence, the initial policy assessment returned:

- ALLOW: 0
- REVIEW: 22
- DENY: 0

I also tested a user DENY decision for the `INTERNET` permission. After the decision was recorded through the backend, the exported audit showed:

- ALLOW: 0
- REVIEW: 21
- DENY: 1

This demonstrates the review and audit process. It does not mean that internet access was blocked on the device.

Android normally grants `INTERNET` automatically, so camera or microphone permissions are more suitable examples when discussing permissions users can control on-device.

Searching for a store-only candidate such as `us.regain` demonstrates the evidence metadata preview when no local APK scan is available.

Store listing information alone is not treated as proof of runtime behavior.

## Running the project locally

The project uses Python for the backend and React with TypeScript for the frontend.

The backend setup was tested with **Python 3.14**.

A recent Node.js and npm installation is also required.

### Backend setup

Open PowerShell in the project root and create a virtual environment:

```powershell
py -3.14 -m venv .venv
```

Install the required Python packages:

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

Start the FastAPI server:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --port 8000
```

The backend runs at:

`http://127.0.0.1:8000`

Interactive API documentation is available at:

`http://127.0.0.1:8000/docs`

### Frontend setup

Open another terminal and navigate to the frontend directory:

```powershell
cd frontend
```

Install the frontend dependencies:

```powershell
npm install
```

Create and configure `frontend/.env.local` using the Firebase settings described earlier.

Start the development server:

```powershell
npm run dev
```

Open the URL printed by Vite.

The default is commonly:

`http://localhost:5173/`

If the port is already occupied, Vite may select another available port.

The application can perform discovery and permission analysis separately from the AI briefing. On-device briefing generation requires compatible browser and local-model support.

## Testing

I tested the backend using two separate Python test suites.

### Discovery and backend tests

From the project root:

```powershell
py -m pytest backend/tests -q
```

Verified result:

```text
20 passed, 1 skipped
```

### Agent, security, and permission API tests

```powershell
py -m unittest discover -s tests -q
```

Verified result:

```text
Ran 41 tests

OK
```

Both test suites were also executed in a newly created Python 3.14 virtual environment using the dependencies installed from `backend/requirements.txt`.

The clean-environment dependency check returned:

```text
No broken requirements found.
```

The FastAPI application also started successfully in that environment.

### Frontend production build

From the `frontend` directory:

```powershell
npm run build
```

The frontend production build completed successfully.

Overall, the verified automated results were **61 passing tests and 1 skipped test**.

These results cover the tested workflows and do not establish compatibility with every Android app, operating system, or browser configuration.

## Current limitations

PrivacyGuard AI is a research prototype, not a replacement for a professional mobile security assessment.

Some important limitations are:

- A permission declared in an Android manifest does not prove that it was granted, exercised, or required.
- Static SDK signatures indicate code presence, not confirmed execution or transmission of personal information.
- Dynamic network traffic analysis was not performed for the current demo.
- The historical BetterHelp APK came from a third-party source, and its publisher identity has not been independently verified.
- The Google Play Data safety form is a developer declaration, and its contents are not independently verified.
- User review choices are recorded as audit events, but permanent permission preferences are not saved.
- The backend currently rejects the **Always Allow** action because permanent preference storage has not been implemented.
- PrivacyGuard AI does not directly modify or block Android operating system permissions.
- Firebase-reported inference location is not independently attested.
- The security gateway is not automatically applied to every application operation.
- The permission-resolution endpoint does not currently authenticate callers.

I have kept these limitations visible because privacy analysis can become misleading when uncertain findings are presented as confirmed risks.

## Project background and what is new

PrivacyGuard AI builds on my earlier undergraduate research project, *Privacy and Security Indicators in Android Mobile Health Applications: A Multi-Method Analysis*.

I conducted that research through Kent State University's Summer Undergraduate Research Experience (SURE) and presented it at the 2026 Ohio Academy of Science Annual Meeting.

That work used static analysis and manual investigation to examine privacy and security characteristics of Android health apps.

For PrivacyGuard AI, I extended the research into an interactive web-based agent prototype.

The new project work includes the backend and evidence pipeline, deterministic policy engine, agent orchestration, security authorization and audit components, Firebase hybrid AI integration, and interactive frontend.

The earlier research dataset and methods provided the starting point for this project.

## Future improvements

There are several directions I would like to explore:

- Support more Android health applications and additional static-analysis report formats.
- Add dynamic network analysis to investigate actual runtime behavior.
- Compare privacy indicators across different application versions.
- Improve APK provenance and signing-certificate verification.
- Expand security checks around agent tool requests.
- Add stronger controls for prompt injection and untrusted external content.
- Implement authenticated user preferences and permanent policy storage.
- Improve explanations for users without a cybersecurity background.

## Demo and license

A public demo video and hosted application link will be added when available.

The local installation instructions above describe how to run the current prototype.

Licensed under the Apache License 2.0. See [LICENSE](LICENSE).

## Author

Mira Khatun

Computer Science — Cybersecurity Concentration

Kent State University
