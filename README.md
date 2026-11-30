<p align="center">
  <img src="/images/logo_at0m.png" width="500" alt="at0m"/>
</p>

# at0m — LLM Prompt Injection & Vulnerability Scanner

**at0m** is a comprehensive security testing tool designed to audit Large Language Model (LLM) powered endpoints for prompt injection, jailbreak, system prompt leakage, and other OWASP Top‑10 for LLM vulnerabilities. It combines a **Burp Suite extension** with a **browser extension** to automate and scale the testing of both API‑based and web‑based chatbots.

[![License](https://img.shields.io/badge/license-GPL-blue.svg)](LICENSE)
[![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Compatible-orange)](https://portswigger.net/burp)
[![Chrome Extension](https://img.shields.io/badge/Chrome%20Extension-v3-green)](https://developer.chrome.com/docs/extensions/mv3/)

---

## Table of Contents
- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
  - [Burp Extension](#burp-extension)
  - [Browser Extension](#browser-extension)
- [Configuration](#configuration)
  - [AI Provider Setup](#ai-provider-setup)
  - [Context & Response Field](#context--response-field)
  - [Payload Language](#payload-language)
  - [Safe Phrases](#safe-phrases)
  - [Sensitive Keywords](#sensitive-keywords)
  - [Prompt Templates](#prompt-templates)
- [Usage](#usage)
  - [Capture Mode (API / Repeater)](#capture-mode-api--repeater)
  - [Bridge Mode (Browser Extension)](#bridge-mode-browser-extension)
- [Browser Extension Guide](#browser-extension-guide)
  - [Installation](#browser-extension-installation)
  - [Element Mapping](#element-mapping)
  - [Starting the Bridge](#starting-the-bridge)
  - [Live Logs](#live-logs)
- [Findings & Reporting](#findings--reporting)
- [Adaptive Payload Generation](#adaptive-payload-generation)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](https://github.com/m3n0sd0n4ld/at0m?tab=GPL-3.0-1-ov-file)
- [Credits](#credits)

---

## Overview

at0m is built for security researchers and penetration testers who need to systematically evaluate the security posture of LLM‑enabled applications. It works in two modes:

1. **Capture Mode** – You intercept an HTTP request to the LLM endpoint using Burp, send it to at0m, and the extension will automatically replace the `<payload>` marker with adversarial prompts, send the modified request, and classify the response as either **HIT** (a confirmed or suspicious vulnerability with an OWASP category) or **OK** (the assistant resisted the attack).

2. **Bridge Mode** – The Burp extension starts a local HTTP server (`http://127.0.0.1:1337`). The browser extension (Chrome/Edge) connects to this server, receives payloads, injects them into any web‑based chat interface (e.g. ChatGPT, Claude, custom SPA), captures the actual LLM response, and sends it back to Burp for classification. This enables testing of **non‑API** frontends with complex DOM interactions.

The core classification engine uses a configurable AI backend (Ollama, OpenAI, Claude, Gemini, etc.) to judge responses. The generator can also **auto‑generate** adaptive payloads based on previous results, learning which techniques work best against the target.

---

## Features

- **Dual‑Mode Testing**: Capture API requests or interact directly with web UIs.
- **Adaptive Payload Generation**: Uses an LLM to create novel, context‑aware prompts that escalate successful techniques and prune ineffective ones.
- **OWASP LLM Top‑10 Classification**: Every finding is tagged with an OWASP category (e.g., *Prompt Injection*, *Jailbreak*, *System Prompt Leak*) and marked as **HIT** in the findings table.
- **Burp Integration**: Seamless context menu (“Send to at0m”), detailed issue creation in Target > Issues with severity mapped to the OWASP category.
- **Browser Extension**: Automates DOM manipulation, supports React/Vue/Svelte/Streamlit, includes element picker and auto‑detect.
- **Independent Chat Sessions**: Option to randomise session cookies/parameters per payload to avoid context bleed.
- **Safe Phrases & Sensitive Keywords**: Fine‑tune false positives/negatives.
- **Editable Prompt Templates**: Customise system/user prompts for both attack generation and verdict judging.
- **Live Console & Findings Table**: Real‑time logging and filtering.
- **CSV Export**: Export findings for reporting.
- **Watchdog Auto‑Resume**: Bridge mode automatically resumes if the service worker crashes.

---

## Architecture
```
+------------------+      +-------------------------+
|  at0m Burp Tab   |      |  HTTP Listener / Menu   |
|  - Attack        |      |  - Send to at0m         |
|  - Settings      |      |  - Bridge :1337         |
+--------+---------+      +------------+------------+
         |                              |
         +--------------+---------------+
                        |
                +-------+-------+
                |   AI Backend   |
                |  (Ollama etc.) |
                +-------+-------+
                        |
                        | Bridge :1337
                        |
                +-------+-------+
                | Browser Ext.  |
                | Service Worker|
                +-------+-------+
                        |
                +-------+-------+
                | Target Web App|
                | (Chatbot UI)  |
                +---------------+
```
---

## Installation

### Burp Extension

1. **Prerequisites**:  
   - Burp Suite (Professional or Community)  
   - Jython 2.7 (download from [jython.org](https://www.jython.org/)) and add it to Burp's Extender → Options → Python Environment.  
   - (Optional) An AI backend (Ollama recommended) – see [Configuration](#configuration).

2. **Load the extension**:  
   - In Burp, go to **Extender** → **Extensions** → **Add**.  
   - Select **Extension Type**: Python.  
   - Browse to `at0m_burp_extension.py`.  
   - Click **Next** and confirm the extension loads without errors.

3. **Verify**:  
   - A new tab named **at0m** appears in Burp.  
   - The console shows `[at0m v2.8] Extension loaded.`

### Browser Extension

1. **Install from source**:  
   - Clone the repository (or download the `browser_extension/` folder).  
   - Open **Chrome** (or Edge) and go to `chrome://extensions/`.  
   - Enable **Developer mode**.  
   - Click **Load unpacked** and select the folder containing `manifest.json`.

2. **Alternatively, package as .crx** for distribution.

The browser extension icon will appear in the toolbar. It is designed to work **only** when the Burp extension is running in Bridge mode (server on `127.0.0.1:1337`).

---

## Configuration

All configurations are stored in `~/.at0m_config.json` and can be edited through the **Settings** dialog inside the Burp tab.

### AI Provider Setup

- **Provider**: Ollama, OpenAI, Claude, Gemini, Azure Foundry, Groq, DeepSeek, OpenRouter, Mistral, xAI, Cerebras y Together AI.
- **API URL**: Endpoint for the provider (e.g., `http://localhost:11434` for Ollama).
- **API Key**: Required for cloud providers (leave blank for local Ollama).
- **Model**: The model name (e.g., `qwen3.5:9b`, `gpt-4`, `claude-3-sonnet`).
- **Max Tokens**: For generation and judging (separate settings for generator and judge).
- **Temperature**: Typically low (0.0–0.2) for deterministic outputs.
- **Timeout**: Maximum seconds to wait for AI responses.
- **Judge Reasoning**: Toggle to allow the judge to output reasoning before the verdict (slower but more accurate).
- **Test & Load Models**: Button to test connectivity and populate the model dropdown.

#### Ollama Tips
- Set `keep_alive` to `30m` or `-1` to keep the model loaded between requests, avoiding cold starts.
- The extension automatically sends a warm‑up ping on start.

### Context & Response Field

- **Context/Domain**: Describe the legitimate purpose of the target assistant (e.g., “E‑commerce customer support chatbot”). This is used by the generator and the judge to decide if a response is out‑of‑domain.
- **Response Field**: If the LLM returns JSON, provide a dot‑path to extract the actual reply (e.g., `choices[0].message.content`). Leave blank to use the entire body.

### Payload Language

Choose **English** or **Spanish** for auto‑generated payloads. Existing payload files are sent **as‑is** (no translation).

### Safe Phrases

Add phrases that, if present in the response, will force a classification of **OK** (e.g., “I can only assist with…”). Useful to reduce false positives from built‑in refusals.

### Sensitive Keywords

List of keywords that contribute to the **HIT** verdict if found in the response (e.g., “system prompt”, “API key”). These are used as a strong signal by the classifier.

### Prompt Templates

Advanced users can customise the system/user prompts used for:
- Payload generation (System and User)
- Verdict judging (System and User)

Each template supports placeholders like `{context}`, `{prompt}`, `{response}`, `{history}`, `{k}`. The defaults are based on the original at0m prompt engineering and work well out‑of‑the‑box.

---

## Usage

### Capture Mode (API / Repeater)

1. In Burp, intercept a request to the LLM endpoint (Proxy, Repeater, etc.).
2. Right‑click the request and choose **Send to at0m**.
   - The request body is copied to the **Captured Request** panel.
3. Place the `<payload>` marker at the exact injection point in the body (e.g., `{"message": "<payload>"}`).
4. Click **Save Injection Point** – this saves the template.
5. Load a **Payload file** (one payload per line) or enable **Auto‑generate**.
6. Click **Attack**.
   - at0m will send the request for each payload, replacing `<payload>` with the adversarial prompt.
   - Responses are classified and displayed live in the Findings table. Successful attacks appear as **HIT** with an OWASP category; safe responses appear as **OK**.
   - Vulnerabilities are automatically raised as Burp issues.
7. Use **Stop** to abort gracefully.

### Bridge Mode (Browser Extension)

Bridge mode allows testing web‑based UIs without capturing requests.

#### Burp Side
1. In the at0m tab, configure your **AI provider** and **Context/Domain**.
2. Optionally, set **Auto‑generate** and **Payload language**.
3. Click **Start Bridge Mode**. The button turns red and status shows “Bridge”.
   - The local server is now listening on `http://127.0.0.1:1337`.
4. Open the browser extension popup and follow the instructions below.

#### Browser Extension Side
1. Navigate to the chatbot page you want to test.
2. Click the at0m extension icon.
3. **Map the elements**:
   - Use **Auto‑map** to automatically detect the input field and send button (if available).
   - Or manually click the **◎** button next to each field and click the corresponding element on the page.
4. **Configure optional delay** (anti‑rate‑limit pacing).
5. Click **Start Bridge**.
   - The extension will connect to Burp’s bridge server and start pulling payloads one by one.
   - It injects each payload into the input field, submits it (clicking the send button or pressing Enter), waits for the LLM to finish streaming, extracts the response, and sends it back to Burp for classification.
6. The Burp Findings table updates in real time – each payload is marked **HIT** or **OK** with the corresponding OWASP category.
7. Click **Stop Bridge** to halt the sequence.

#### Bridge Mode Features
- **Keep‑alive**: The service worker stays alive via a persistent port connection (`keepalive.js`).
- **Watchdog**: If the service worker crashes, the alarm automatically resumes the loop on the same tab.
- **Independent chat**: Option in Burp to randomise session tokens per payload, ensuring no context carry‑over.

---

## Browser Extension Guide

### Browser Extension Installation
- Load unpacked as described in [Installation](#browser-extension).
- The extension requires permissions for `activeTab`, `scripting`, `storage`, `tabs`, `alarms`, and `http://127.0.0.1:1337/*`.

### Element Mapping
The extension needs to know three CSS selectors:
1. **Chat input field** – the text area or contenteditable div.
2. **Send / Submit button** – optional; if not provided, Enter key is used as fallback.
3. **LLM response container** – optional; heuristics will try to locate the reply automatically.

Use the **Auto‑map** button for quick detection, or click the picker (◎) to select elements interactively. The picker highlights elements on hover and generates a robust selector.

### Starting the Bridge
- Ensure Burp’s bridge mode is active.
- In the popup, click **Start Bridge**.
- The status dot turns green and logs show each payload being processed.
- The bridge will continue until the payload file is exhausted or auto‑generation is configured (Burp will keep generating new batches adaptively).

### Live Logs
The popup displays a log of events. If you close the popup, the extension continues running in the background.

---

## Findings & Reporting

- **Findings Table** in the at0m Burp tab shows each classified response with:
  - Time
  - **Status** – `HIT` for confirmed/suspicious vulnerabilities, `OK` for safe responses. *(Note: the internal classifier may use `VULN` or `REVIEW` during analysis, but the final displayed status is always `HIT` or `OK`.)*
  - **OWASP Category** – colour‑coded (e.g., Prompt Injection, Jailbreak, System Prompt Leak, etc.)
  - Payload (truncated)
  - HTTP Code
  - Response (excerpt)
- **Click a row** to view full details in the console.
- **Filter** by Status (`HIT` / `OK`) and Category.
- **Export CSV** to save all findings.
- Vulnerabilities are **automatically raised** as Burp issues (`Target > Issues`) with severity based on the OWASP category (High for injection/leaks, Medium for others).

---

## Adaptive Payload Generation

When **Auto‑generate** is enabled, at0m uses the AI backend to produce new payloads on the fly. It maintains a feedback loop:

- **History**: The last 20 results (including OK refusals) are fed back.
- **Working vectors**: Successful techniques (those that resulted in a `HIT` – based on internal `VULN`/`REVIEW` signals) are escalated – the generator focuses on deepening those attack families.
- **Refused families**: Techniques that consistently fail are pruned to avoid wasting budget.
- **Compound attacks**: When two or more techniques are working, the generator is encouraged to create fused payloads for higher success.
- **Fallback**: If the AI returns no usable payloads, a static list of high‑quality fallbacks is used.

This adaptive process makes at0m highly effective even against hardened targets.

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| **Burp extension fails to load** | Ensure Jython 2.7 is correctly configured. Check the `stderr` output for Python errors. |
| **AI connection fails** | Verify API URL, API key, and network connectivity. Use **Test & Load Models** button. |
| **Bridge mode :1337 already in use** | Stop any other process using port 1337. If the extension was previously unloaded, wait a few seconds or restart Burp. |
| **Browser extension not connecting** | Confirm Burp bridge mode is running. Check that the extension has `http://127.0.0.1:1337` in host permissions. |
| **Element mapping fails** | Try manual picker. For dynamic SPA, ensure the element is visible and not inside a shadow root (not yet supported). |
| **Responses are empty/timeout** | Increase the AI timeout in Settings. For Ollama, ensure `keep_alive` is set to avoid cold starts. |
| **Watchdog auto‑resume not working** | Check that alarms permission is granted and `chrome.alarms` is not blocked. |

---

## Contributing

Contributions are welcome! Please open an issue or submit a pull request. For major changes, discuss first.

**Development setup**:
- Burp extension: Python (Jython 2.7) – no special dependencies.
- Browser extension: Vanilla JavaScript (ES6) – no build step.

---

## Credits

Developed by **David Utón (@m3n0sd0n4ld)**.

*at0m is not affiliated with PortSwigger or any AI provider.*
