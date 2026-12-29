# Prism: anti-phishing app for Android (A07 AI agent)

Prism checks links, phone numbers and messages for scams. Every scan runs on the phone (rules + a machine-learning
model); Prism Plus also asks **Google Web Risk** whether a link is a known phishing or malware site.

**Download the app:** [latest release](https://github.com/steamricehuaha/A07-AI-agent/releases/latest) → `Prism-v2.apk`

**Install and setup, step by step:** [SETUP-GUIDE.md](SETUP-GUIDE.md)

## Plans

| | Free | Plus |
|---|---|---|
| Manual scan on the phone | 10 a day | Unlimited |
| Google Web Risk check | – | Every scan |
| Auto-Protection (links on screen and copied links) | – | Yes |

## What is in this repository

| Folder | What |
|---|---|
| `Prism-main/` | The Android app (Kotlin, Jetpack Compose). Open this folder in Android Studio. |
| `prism-backend/` | The server (Node.js): accounts, plans, admin, and the Google Web Risk check. The Google key stays here. |
| `ml/` | Training script and notes for the URL model (84.7% accuracy on 48,390 unseen links). |
| `render.yaml` | One-click setup of the server on Render (free), with data kept in Turso. |

## How it fits together

```
Android app  --HTTPS-->  Prism server (Render)  --->  Google Web Risk
                               |
                               +--> Turso database (accounts, history)
```
