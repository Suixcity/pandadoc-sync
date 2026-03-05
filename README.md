# pandadoc-sync

Google Cloud Function that listens for PandaDoc webhook events and automatically syncs executed documents to HubSpot and Google Drive — with intelligent folder hierarchies, deal associations, and multi-workspace support.

## Overview

When a document is sent or completed in PandaDoc, this function receives the webhook, downloads the PDF, and syncs it to two destinations:

1. **HubSpot** — uploads the PDF to the Files library with a structured folder path, creates a Note with the file attached, and associates the note to all linked contacts, companies, and the deal
2. **Google Drive** — uploads to a Shared Drive in a nested folder hierarchy: `PandaDoc / {Workspace} / {Company} / {Document Type} / {Status} /`

Company name is extracted from PandaDoc tokens (`Client.Company`, `Company.Name`) with fallbacks to recipient email or domain. Document type comes from the first `auto-*` tag on the document. HubSpot deal association is read from PandaDoc's `linked_objects`.

## Requirements

| Requirement | Detail |
|---|---|
| GCP account | Cloud Functions, Secret Manager |
| PandaDoc | Admin access to configure webhooks and API keys |
| HubSpot | Private App token with files and notes write access |
| Google Drive | Shared Drive with a service account as Editor |
| Python | 3.11+ (local testing only) |

## Tech Stack

| Layer | Technology |
|---|---|
| Runtime | Python 3.11, GCP Cloud Functions |
| Webhook validation | HMAC-SHA256 signature verification |
| Secrets | GCP Secret Manager |
| HubSpot | Files API v3, Notes CRM API, Associations API v4 |
| Google Drive | Google Drive API v3, service account auth |

## Multi-Workspace Support

Multiple PandaDoc workspaces (e.g. `sales`, `legal`, `hr`, `operations`, `executive`) are supported in a single deployment. Each workspace has its own webhook secret and API key stored in Secret Manager. The workspace is identified from the webhook URL path:

```
https://YOUR_FUNCTION_URL/sales      → sales workspace
https://YOUR_FUNCTION_URL/legal      → legal workspace
https://YOUR_FUNCTION_URL/hr         → hr workspace
```

To add a workspace, add it to `ORG_WEBHOOK_SECRETS` and `ORG_API_KEYS` in `main.py` and store the corresponding secrets in Secret Manager.

## Event Filtering

Only the following webhook events are processed — all others are silently acknowledged:

| Event | Status | Trigger |
|---|---|---|
| `document_state_changed` | `document.sent` | Document sent to recipient |
| `document_completed_pdf_ready` | any | PDF ready after completion |

## Folder Structure

**HubSpot Files:**
```
/pandadoc_sync/{Company Name}/{Document Type}/{Status}/[Status] Filename.pdf
```

**Google Drive:**
```
PandaDoc/
└── {Workspace}/
    └── {Company Name}/
        └── {Document Type}/
            └── {Status}/
                └── [Status] Filename.pdf
```

## Setup

**1. Store secrets in GCP Secret Manager**

Create these secrets in your GCP project:

| Secret name | Value |
|---|---|
| `PANDADOC_WEBHOOK_SECRET_{ORG}` | Webhook signing secret from PandaDoc |
| `PANDADOC_API_KEY_{ORG}` | PandaDoc API key for the workspace |
| `HUBSPOT_PRIVATE_APP_TOKEN` | HubSpot Private App token |
| `GOOGLE_SERVICE_ACCOUNT_KEY` | Service account JSON key (as string) |
| `GOOGLE_DRIVE_SHARED_DRIVE_ID` | Shared Drive ID from the Drive URL |

**2. Deploy the Cloud Function**

```bash
gcloud functions deploy pandadoc-webhook \
  --gen2 \
  --runtime python311 \
  --trigger-http \
  --allow-unauthenticated \
  --set-env-vars GCP_PROJECT=YOUR_PROJECT_ID,ENV=gcp \
  --region us-central1
```

**3. Configure PandaDoc webhooks**

In PandaDoc Admin → Webhooks, create one webhook subscription per workspace:
- URL: `https://YOUR_FUNCTION_URL/{workspace_name}`
- Events: `document_state_changed`, `document_completed_pdf_ready`
- Copy the signing secret and store it as `PANDADOC_WEBHOOK_SECRET_{ORG}` in Secret Manager

**4. Local development**

```bash
cp secrets.example.json secrets.json
# Fill in your values
ENV=local functions-framework --target pandadoc_webhook_handler
```

## License

MIT — see [LICENSE](LICENSE)
