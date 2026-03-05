import functions_framework
import requests
import json
import os
import hmac
import hashlib
import datetime
from google.oauth2 import service_account
from googleapiclient.discovery import build
from googleapiclient.http import MediaInMemoryUpload
from google.cloud import secretmanager

# --- Configuration ---
PROJECT_ID = os.environ.get("GCP_PROJECT")
ENV = os.environ.get("ENV", "gcp")  # Default to 'gcp' if no env is set
g_secrets = {}  # Global cache for secrets

# =============================================================================
# MULTI-ORGANIZATION CONFIGURATION
# =============================================================================
# Each PandaDoc organization has its own webhook secret.
# Map organization identifiers to their secret names in Secret Manager.
# You can identify orgs via:
#   1. URL path: /webhook/sales, /webhook/legal (recommended)
#   2. Query param: /webhook?org=sales
#   3. A field in the payload if PandaDoc provides org info
#
# Structure: { "org_identifier": "SECRET_MANAGER_SECRET_NAME" }
# =============================================================================

ORG_WEBHOOK_SECRETS = {
    "operations": "PANDADOC_WEBHOOK_SECRET_OPERATIONS",
    "hr": "PANDADOC_WEBHOOK_SECRET_HR",
    "legal": "PANDADOC_WEBHOOK_SECRET_LEGAL",
    "sales": "PANDADOC_WEBHOOK_SECRET_SALES",
    "executive": "PANDADOC_WEBHOOK_SECRET_EXECUTIVE",
    # Add additional workspaces here as needed
    # Fallback for single-org or legacy setup
    "default": "PANDADOC_WEBHOOK_SECRET",
}

# =============================================================================
# PANDADOC API KEYS PER ORGANIZATION
# =============================================================================
# Each PandaDoc organization has its own API key for downloading documents.
# =============================================================================

ORG_API_KEYS = {
    "operations": "PANDADOC_API_KEY_OPERATIONS",
    "hr": "PANDADOC_API_KEY_HR",
    "legal": "PANDADOC_API_KEY_LEGAL",
    "sales": "PANDADOC_API_KEY_SALES",
    "executive": "PANDADOC_API_KEY_EXECUTIVE",
    # Add additional workspaces here as needed
    # Fallback for single-org or legacy setup
    "default": "PANDADOC_API_KEY",
}

# =============================================================================
# EVENT FILTERING CONFIGURATION
# =============================================================================
# Only process webhooks that match these criteria:
#   - event: "document_state_changed" AND status: "document.sent"
#   - event: "document_completed_pdf_ready"
# =============================================================================

ALLOWED_EVENTS = {
    # (event_type, status) tuples - status can be None if not applicable
    ("document_state_changed", "document.sent"),
    ("document_completed_pdf_ready", None),  # Status not checked for this event
}


# --- Secret Manager Helper ---

def load_local_secrets():
    """Loads all secrets from a local secrets.json file."""
    print("Running in LOCAL mode. Loading secrets from secrets.json...")
    try:
        with open('secrets.json', 'r') as f:
            secrets = json.load(f)
            # Load core secrets (non-org-specific)
            g_secrets["HUBSPOT_PRIVATE_APP_TOKEN"] = secrets.get("HUBSPOT_PRIVATE_APP_TOKEN")
            g_secrets["GOOGLE_SERVICE_ACCOUNT_KEY"] = secrets.get("GOOGLE_SERVICE_ACCOUNT_KEY")
            g_secrets["GOOGLE_DRIVE_SHARED_DRIVE_ID"] = secrets.get("GOOGLE_DRIVE_SHARED_DRIVE_ID")
            
            # Load all org-specific webhook secrets
            for org, secret_name in ORG_WEBHOOK_SECRETS.items():
                if secret_name in secrets:
                    g_secrets[secret_name] = secrets[secret_name]
            
            # Load all org-specific API keys
            for org, secret_name in ORG_API_KEYS.items():
                if secret_name in secrets:
                    g_secrets[secret_name] = secrets[secret_name]
            
            # Backward compatibility: load generic secrets
            if "PANDADOC_WEBHOOK_SECRET" in secrets:
                g_secrets["PANDADOC_WEBHOOK_SECRET"] = secrets["PANDADOC_WEBHOOK_SECRET"]
            if "PANDADOC_API_KEY" in secrets:
                g_secrets["PANDADOC_API_KEY"] = secrets["PANDADOC_API_KEY"]

        # Check core secrets (non-org-specific)
        core_secrets = ["HUBSPOT_PRIVATE_APP_TOKEN", 
                       "GOOGLE_SERVICE_ACCOUNT_KEY", "GOOGLE_DRIVE_SHARED_DRIVE_ID"]
        missing = [s for s in core_secrets if not g_secrets.get(s)]
        if missing:
            print(f"Warning: Missing secrets: {missing}")
            return False

        print("Local secrets loaded.")
        return True
    except FileNotFoundError:
        print("CRITICAL: 'secrets.json' file not found. Please create it.")
        return False
    except json.JSONDecodeError:
        print("CRITICAL: 'secrets.json' file is not valid JSON.")
        return False
    except Exception as e:
        print(f"CRITICAL: Could not load secrets.json. Error: {e}")
        return False


def get_secret(secret_id, version_id="latest"):
    """Retrieves a secret from cache, GCP Secret Manager, or local file."""
    if secret_id in g_secrets:
        return g_secrets[secret_id]

    if ENV == "gcp":
        print(f"Fetching GCP Secret: {secret_id}")
        try:
            client = secretmanager.SecretManagerServiceClient()
            name = f"projects/{PROJECT_ID}/secrets/{secret_id}/versions/{version_id}"
            response = client.access_secret_version(request={"name": name})
            secret_value = response.payload.data.decode("UTF-8")
            g_secrets[secret_id] = secret_value
            return secret_value
        except Exception as e:
            print(f"Warning: Could not get GCP secret {secret_id}: {e}")
            return None

    print(f"Error: Secret {secret_id} not found in local cache.")
    return None


# --- Event Filtering ---

def should_process_event(event_type, doc_status):
    """
    Determines if this webhook event should be processed based on filtering rules.
    
    Returns:
        tuple: (should_process: bool, reason: str)
    """
    # Check for exact match with status
    if (event_type, doc_status) in ALLOWED_EVENTS:
        return True, f"Matched: event={event_type}, status={doc_status}"
    
    # Check for events where status doesn't matter (status=None in config)
    if (event_type, None) in ALLOWED_EVENTS:
        return True, f"Matched: event={event_type} (status not required)"
    
    return False, f"Ignored: event={event_type}, status={doc_status}"


def extract_event_info(payload):
    """
    Extracts event type and document data from webhook payload.
    
    PandaDoc webhooks come as an array with structure:
    [{"event": "event_type", "data": {...}}]
    
    Returns:
        tuple: (event_type, doc_data, error_message)
    """
    if not payload or not isinstance(payload, list) or len(payload) == 0:
        return None, None, "Invalid payload: expected non-empty array"
    
    first_item = payload[0]
    
    if "event" not in first_item:
        return None, None, "Invalid payload: missing 'event' field"
    
    if "data" not in first_item:
        return None, None, "Invalid payload: missing 'data' field"
    
    return first_item["event"], first_item["data"], None


# --- PandaDoc Helpers ---

def format_status(doc_status):
    """Formats the PandaDoc status string for display."""
    if not doc_status:
        return "Unknown"
    status = doc_status.replace('document.', '').replace('_', ' ').title()
    return status


def find_auto_tag(tags):
    """Finds the first tag starting with 'auto-' and returns the suffix."""
    if not tags:
        return "General"
    for tag in tags:
        if tag.lower().startswith('auto-'):
            return tag[5:]
    return "General"


# --- HubSpot Helper ---

def _hubspot_api_request(method, url, token, **kwargs):
    """Helper function for making authenticated HubSpot API requests."""
    headers = {"Authorization": f"Bearer {token}"}
    
    if 'files' not in kwargs:
        headers["Content-Type"] = "application/json"

    try:
        if method.upper() == 'POST':
            response = requests.post(url, headers=headers, **kwargs)
        elif method.upper() == 'GET':
            response = requests.get(url, headers=headers, **kwargs)
        elif method.upper() == 'PUT':
            response = requests.put(url, headers=headers, **kwargs)

        if not response.ok:
            print(f"HubSpot API Error: {response.status_code} {response.reason} for url: {url}")
            print(f"Response body: {response.text}")
            response.raise_for_status()

        if response.status_code == 204:
            return None

        return response.json()
    except requests.exceptions.HTTPError:
        raise
    except Exception as e:
        print(f"HubSpot API request failed: {e}")
        raise


# --- Multi-Organization Webhook Validation ---

def get_org_from_request(request):
    """
    Extracts organization identifier from the request.
    
    Supports multiple methods:
    1. URL path: /sales or /webhook/sales -> "sales"
    2. Query parameter: ?org=sales -> "sales"
    3. Custom header: X-PandaDoc-Org: sales -> "sales"
    
    Returns:
        str: Organization identifier or "default"
    """
    # Method 1: Check URL path
    # Cloud Functions pass the path after the function name
    # e.g., if URL is .../function_name/sales, request.path = "/sales"
    path = request.path
    path_parts = [p for p in path.strip('/').split('/') if p]  # Remove empty strings
    
    # Check each part of the path for a known org
    for part in path_parts:
        org = part.lower()
        if org in ORG_WEBHOOK_SECRETS and org != "default":
            print(f"Organization identified from path: {org}")
            return org
    
    # Method 2: Check query parameter
    org_param = request.args.get('org', '').lower()
    if org_param and org_param in ORG_WEBHOOK_SECRETS:
        print(f"Organization identified from query param: {org_param}")
        return org_param
    
    # Method 3: Check custom header (if you configure PandaDoc to send one)
    org_header = request.headers.get('X-PandaDoc-Org', '').lower()
    if org_header and org_header in ORG_WEBHOOK_SECRETS:
        print(f"Organization identified from header: {org_header}")
        return org_header
    
    print("No organization identifier found, using default")
    return "default"


def validate_pandadoc_signature(request, org_identifier="default"):
    """
    Validates the incoming webhook signature for a specific organization.
    
    Args:
        request: The Flask request object
        org_identifier: Which organization's secret to use for validation
    
    Returns:
        tuple: (is_valid: bool, error_message: str or None)
    """
    try:
        # Get the correct secret for this organization
        secret_name = ORG_WEBHOOK_SECRETS.get(org_identifier, ORG_WEBHOOK_SECRETS["default"])
        secret = get_secret(secret_name)
        
        if not secret:
            return False, f"Webhook secret not found for org '{org_identifier}' (secret: {secret_name})"

        # PandaDoc sends signature as a query parameter
        signature = request.args.get("signature")
        if not signature:
            signature = request.headers.get("X-Pandadoc-Signature")
            if signature:
                signature = signature.split('=')[1] if '=' in signature else signature

        if not signature:
            return False, "No signature found in query parameters or headers"

        request_body = request.get_data()

        digest = hmac.new(
            key=secret.encode('utf-8'),
            msg=request_body,
            digestmod=hashlib.sha256
        ).hexdigest()

        if hmac.compare_digest(digest, signature):
            print(f"Webhook signature validated for org: {org_identifier}")
            return True, None
        else:
            return False, f"Signature mismatch for org {org_identifier}"

    except Exception as e:
        return False, f"Signature validation error: {e}"


def validate_pandadoc_signature_any_org(request):
    """
    Attempts to validate signature against ALL configured organization secrets.
    
    Use this if you can't identify the org before validation.
    Less secure but works when org identity isn't in the URL/params.
    
    Returns:
        tuple: (is_valid: bool, org_identifier: str or None)
    """
    request_body = request.get_data()
    
    signature = request.args.get("signature")
    if not signature:
        signature = request.headers.get("X-Pandadoc-Signature")
        if signature:
            signature = signature.split('=')[1] if '=' in signature else signature
    
    if not signature:
        print("Error: No signature found.")
        return False, None
    
    # Try each organization's secret
    for org_id, secret_name in ORG_WEBHOOK_SECRETS.items():
        secret = get_secret(secret_name)
        if not secret:
            continue
        
        digest = hmac.new(
            key=secret.encode('utf-8'),
            msg=request_body,
            digestmod=hashlib.sha256
        ).hexdigest()
        
        if hmac.compare_digest(digest, signature):
            print(f"Signature matched for organization: {org_id}")
            return True, org_id
    
    print("Error: Signature did not match any configured organization.")
    return False, None


# --- Main Function Entry Point ---

@functions_framework.http
def pandadoc_webhook_handler(request):
    """
    Main HTTP Cloud Function to handle incoming PandaDoc webhooks.
    
    Supports multiple PandaDoc organizations with different webhook secrets.
    Filters events to only process:
      - document_state_changed with status document.sent
      - document_completed_pdf_ready
    """

    # =========================================================================
    # PHASE 1: VALIDATION (fail fast before doing ANY work)
    # =========================================================================
    
    # --- Identify Organization and Validate Signature FIRST ---
    # This must happen before any other processing to prevent retries
    # from causing duplicate saves to HubSpot/Drive
    
    if ENV == "local":
        print("Running in LOCAL mode. Skipping signature validation.")
        org_identifier = "local"
    else:
        org_identifier = get_org_from_request(request)
        
        if org_identifier != "default":
            # We know which org, validate with their specific secret
            is_valid, error_msg = validate_pandadoc_signature(request, org_identifier)
            if not is_valid:
                print(f"Webhook validation failed for org {org_identifier}: {error_msg}")
                # Return 200 to prevent PandaDoc from retrying
                # Log the error but don't let it cause duplicate processing
                return ("OK: Signature validation failed, ignoring webhook", 200)
        else:
            # Unknown org, try all secrets (fallback)
            is_valid, matched_org = validate_pandadoc_signature_any_org(request)
            if not is_valid:
                print("Webhook validation failed (tried all org secrets).")
                # Return 200 to prevent retries
                return ("OK: Signature validation failed, ignoring webhook", 200)
            org_identifier = matched_org
        
        print(f"Webhook validated for organization: {org_identifier}")

    # --- Check for JSON content type ---
    if not request.is_json:
        print("Invalid content type received")
        return ("OK: Invalid content type, ignoring", 200)

    # --- Parse payload and check event type BEFORE loading other secrets ---
    try:
        payload = request.get_json()
    except Exception as e:
        print(f"Failed to parse JSON payload: {e}")
        return ("OK: Invalid JSON, ignoring", 200)

    # --- Extract Event Information ---
    event_type, doc_data, error = extract_event_info(payload)
    if error:
        print(f"Payload parsing error: {error}")
        return (f"OK: {error}, ignoring", 200)

    doc_id = doc_data.get('id')
    doc_name = doc_data.get('name')
    doc_status = doc_data.get('status')

    print(f"Received webhook - Event: {event_type}, Doc: {doc_id}, Status: {doc_status}")

    # --- Event Filtering ---
    should_process, filter_reason = should_process_event(event_type, doc_status)

    if not should_process:
        print(f"Event filtered out: {filter_reason}")
        return (f"OK: {filter_reason}", 200)

    print(f"Event accepted: {filter_reason}")

    # =========================================================================
    # PHASE 2: LOAD SECRETS (only after validation passes)
    # =========================================================================
    
    if ENV == "local":
        if not load_local_secrets():
            print("Local secrets file missing or corrupt")
            # Return 200 to prevent retries - this is a config issue, not a webhook issue
            return ("OK: Server configuration error, please check logs", 200)
    else:
        # In GCP, verify core secrets are available (non-org-specific)
        core_secrets = ["HUBSPOT_PRIVATE_APP_TOKEN",
                       "GOOGLE_SERVICE_ACCOUNT_KEY", "GOOGLE_DRIVE_SHARED_DRIVE_ID"]
        missing_secrets = [s for s in core_secrets if not get_secret(s)]
        if missing_secrets:
            print(f"Error: Missing core secrets: {missing_secrets}")
            # Return 200 to prevent retries
            return ("OK: Server configuration error, please check logs", 200)
        
        # Verify org-specific API key is available
        api_key_secret_name = ORG_API_KEYS.get(org_identifier, ORG_API_KEYS["default"])
        if not get_secret(api_key_secret_name):
            print(f"Error: Missing PandaDoc API key for org '{org_identifier}' (secret: {api_key_secret_name})")
            return ("OK: Server configuration error, please check logs", 200)

    # =========================================================================
    # PHASE 3: PROCESS WEBHOOK (all validation passed)
    # =========================================================================

    try:
        # --- Continue with normal processing ---
        def find_token_value(token_list, key_name):
            for token in token_list:
                if key_name in token:
                    return token[key_name]
            return None

        def find_hubspot_link(linked_objects):
            for obj in linked_objects:
                if obj.get('provider') == 'hubspot' and obj.get('entity_type') == 'deal':
                    return obj
            return None

        def get_client_email_or_domain(recipients, use_full_email=False):
            """
            Finds the recipient with 'Client' role and extracts their email or domain.

            Args:
                recipients: List of recipient objects from PandaDoc
                use_full_email: If True, returns full email address; if False, returns domain only

            Returns:
                Full email or domain part (e.g., 'client@example.com' or 'Taniwha.us')
            """
            for recipient in recipients:
                roles = recipient.get('roles', [])
                if 'Client' in roles:
                    email = recipient.get('email', '')
                    if email and '@' in email:
                        if use_full_email:
                            return email
                        else:
                            domain = email.split('@')[1]
                            # Capitalize first letter for nicer folder name
                            return domain.capitalize()
            return None

        def get_external_signer_email_or_domain(recipients, created_by, sent_by, use_full_email=False):
            """
            Finds a signer whose email domain differs from the created_by/sent_by user.
            This identifies the external party (client/customer) when no 'Client' role is set.

            Args:
                recipients: List of recipient objects from PandaDoc
                created_by: User who created the document
                sent_by: User who sent the document
                use_full_email: If True, returns full email address; if False, returns domain only

            Returns:
                Full email or domain part (e.g., 'client@example.com' or 'Taniwha.us')
            """
            # Get the internal domain(s) from created_by and sent_by
            internal_domains = set()

            created_by_email = created_by.get('email', '') if created_by else ''
            if created_by_email and '@' in created_by_email:
                internal_domains.add(created_by_email.split('@')[1].lower())

            sent_by_email = sent_by.get('email', '') if sent_by else ''
            if sent_by_email and '@' in sent_by_email:
                internal_domains.add(sent_by_email.split('@')[1].lower())

            if not internal_domains:
                return None

            # Find the first signer with a different domain
            for recipient in recipients:
                if recipient.get('recipient_type') == 'signer':
                    email = recipient.get('email', '')
                    if email and '@' in email:
                        domain = email.split('@')[1]
                        if domain.lower() not in internal_domains:
                            if use_full_email:
                                return email
                            else:
                                # Capitalize first letter for nicer folder name
                                return domain.capitalize()
            return None

        # --- Extract Key Metadata ---
        tokens = doc_data.get('tokens', [])
        tags = doc_data.get('tags', [])
        linked_objects = doc_data.get('linked_objects', [])
        recipients = doc_data.get('recipients', [])
        created_by = doc_data.get('created_by', {})
        sent_by = doc_data.get('sent_by', {})

        # For Legal and HR workspaces, use full email address instead of just domain
        # when falling back from tokens (for individual-focused documents)
        use_full_email = (org_identifier or '').lower() in ('legal', 'hr')

        # Try to get company name with multiple fallbacks
        # Tokens (Client.Company, Company.Name) always take priority
        # For email fallbacks: Legal/HR use full email, others use domain only
        company_name = (
            find_token_value(tokens, 'Client.Company') or
            find_token_value(tokens, 'Company.Name') or
            get_client_email_or_domain(recipients, use_full_email=use_full_email) or
            get_external_signer_email_or_domain(recipients, created_by, sent_by, use_full_email=use_full_email) or
            'Unknown Company'
        )
        document_type = find_auto_tag(tags)

        hubspot_link = find_hubspot_link(linked_objects)
        hubspot_deal_id = hubspot_link.get('entity_id') if hubspot_link else None

        print(f"Data parsed:")
        print(f"  Organization: {org_identifier}")
        print(f"  Company: {company_name}")
        print(f"  DocType: {document_type} (from tags: {tags})")
        print(f"  HS Deal: {hubspot_deal_id}")

        # --- Get PandaDoc PDF (using org-specific API key) ---
        api_key_secret_name = ORG_API_KEYS.get(org_identifier, ORG_API_KEYS["default"])
        pandadoc_api_key = get_secret(api_key_secret_name)
        
        pdf_content, pdf_filename = get_pandadoc_pdf(doc_id, doc_name, pandadoc_api_key)
        if not pdf_content:
            raise Exception("Failed to download PDF from PandaDoc")

        # Add status prefix to filename
        status_display = format_status(doc_status)
        pdf_filename_with_status = f"[{status_display}] {pdf_filename}"

        # --- Sync to HubSpot (if we have a Deal ID) ---
        if hubspot_deal_id:
            hubspot_success = sync_to_hubspot(
                pdf_content,
                pdf_filename_with_status,
                hubspot_deal_id,
                company_name,
                document_type,
                doc_status,
                g_secrets.get("HUBSPOT_PRIVATE_APP_TOKEN")
            )
            if not hubspot_success:
                print("Warning: HubSpot sync failed. Continuing to Google Drive.")
        else:
            print("No HubSpot Deal ID found. Skipping HubSpot sync.")

        # --- Sync to Google Drive ---
        drive_success = sync_to_google_drive(
            pdf_content,
            pdf_filename_with_status,
            company_name,
            document_type,
            doc_status,
            g_secrets.get("GOOGLE_SERVICE_ACCOUNT_KEY"),
            g_secrets.get("GOOGLE_DRIVE_SHARED_DRIVE_ID"),
            org_identifier
        )
        if not drive_success:
            raise Exception("Google Drive sync failed.")

        print(f"Successfully processed Document ID: {doc_id}")
        return ("OK: Sync complete", 200)

    except Exception as e:
        print(f"CRITICAL Error processing webhook: {e}")
        return ("Internal Server Error", 500)


# --- Service-Specific Functions ---

def get_pandadoc_pdf(doc_id, doc_name, api_key):
    """Downloads the PDF content from PandaDoc."""
    print(f"Downloading PDF for doc: {doc_id}")
    url = f"https://api.pandadoc.com/public/v1/documents/{doc_id}/download"
    
    # Strip any whitespace/newlines that might have been added to the secret
    clean_api_key = api_key.strip() if api_key else None
    
    if not clean_api_key:
        print("Error: PandaDoc API key is empty or None")
        return None, None
    
    # Debug: show key length and first/last few chars (safe for logs)
    print(f"API Key length: {len(clean_api_key)}, starts with: {clean_api_key[:4]}..., ends with: ...{clean_api_key[-4:]}")
    
    headers = {"Authorization": f"API-Key {clean_api_key}"}

    try:
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        pdf_filename = f"{doc_name.replace('/', '_')}.pdf"
        print("PDF Downloaded.")
        return response.content, pdf_filename
    except Exception as e:
        print(f"PandaDoc PDF download error: {e}")
        return None, None


def sync_to_hubspot(pdf_content, filename, deal_id, company_name, document_type, doc_status, token):
    """
    Uploads the PDF to HubSpot with folder hierarchy, creates a Note, and associates them.
    """
    print(f"Syncing to HubSpot for Deal ID: {deal_id}")

    try:
        # 1. Get associated Contact and Company IDs from the Deal
        print(f"Getting associations for Deal {deal_id}...")
        assoc_url = f"https://api.hubapi.com/crm/v3/objects/deals/{deal_id}?associations=contact&associations=company"
        assoc_data = _hubspot_api_request('GET', assoc_url, token)

        contact_ids = []
        if 'contacts' in assoc_data.get('associations', {}):
            contact_ids = [assoc['id'] for assoc in assoc_data['associations']['contacts']['results']]

        company_ids = []
        if 'companies' in assoc_data.get('associations', {}):
            company_ids = [assoc['id'] for assoc in assoc_data['associations']['companies']['results']]

        print(f"Found {len(contact_ids)} contacts and {len(company_ids)} companies.")
        if not contact_ids and not company_ids:
            print("No contacts or companies associated with this deal. Skipping HubSpot sync.")
            return True

        # 2. Upload the file to HubSpot with folder hierarchy
        status_display = format_status(doc_status)
        folder_path = f'/pandadoc_sync/{company_name}/{document_type}/{status_display}'

        print(f"Uploading file '{filename}' to HubSpot folder: {folder_path}...")
        file_upload_url = "https://api.hubapi.com/files/v3/files"
        file_options = {
            "access": "PRIVATE", "overwrite": True,
            "duplicateValidationStrategy": "NONE", "duplicateValidationScope": "EXACT_FOLDER"
        }
        form_data = {
            'file': (filename, pdf_content, 'application/pdf'),
            'options': (None, json.dumps(file_options), 'application/json'),
            'folderPath': (None, folder_path)
        }
        headers = {"Authorization": f"Bearer {token}"}
        upload_response = requests.post(file_upload_url, headers=headers, files=form_data)
        upload_response.raise_for_status()

        file_id = upload_response.json().get('id')
        if not file_id:
            raise Exception("File upload succeeded but did not return a File ID.")
        print(f"File uploaded successfully. File ID: {file_id}")

        # 3. Create the Note and attach the File
        print(f"Creating HubSpot Note and attaching file {file_id}...")
        timestamp = datetime.datetime.utcnow().isoformat() + 'Z'

        note_body = f"PandaDoc document '{filename}' has been added to Google Drive and HubSpot."

        note_properties = {
            "hs_timestamp": timestamp,
            "hs_note_body": note_body,
            "hs_attachment_ids": str(file_id)
        }
        note_payload = {"properties": note_properties}
        note_url = "https://api.hubapi.com/crm/v3/objects/notes"

        note_response = _hubspot_api_request('POST', note_url, token, json=note_payload)
        note_id = note_response.get('id')
        if not note_id:
            raise Exception("Note created but did not return a Note ID.")
        print(f"Note created successfully. Note ID: {note_id}")

        # 4. Associate the Note to Contacts
        if contact_ids:
            print(f"Associating Note {note_id} to {len(contact_ids)} contacts...")
            assoc_url = f"https://api.hubapi.com/crm/v4/associations/note/contact/batch/create"
            assoc_inputs = [
                {
                    "from": {"id": note_id},
                    "to": {"id": c_id},
                    "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 202}]
                } for c_id in contact_ids
            ]
            _hubspot_api_request('POST', assoc_url, token, json={"inputs": assoc_inputs})
            print("Note associated with contacts.")

        # 5. Associate the Note to Companies
        if company_ids:
            print(f"Associating Note {note_id} to {len(company_ids)} companies...")
            assoc_url = f"https://api.hubapi.com/crm/v4/associations/note/company/batch/create"
            assoc_inputs = [
                {
                    "from": {"id": note_id},
                    "to": {"id": c_id},
                    "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 190}]
                } for c_id in company_ids
            ]
            _hubspot_api_request('POST', assoc_url, token, json={"inputs": assoc_inputs})
            print("Note associated with companies.")

        # 6. Associate the Note to the Deal
        print(f"Associating Note {note_id} to Deal {deal_id}...")
        assoc_url = f"https://api.hubapi.com/crm/v4/associations/note/deal/batch/create"
        assoc_inputs = [
            {
                "from": {"id": note_id},
                "to": {"id": deal_id},
                "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 214}]
            }
        ]
        _hubspot_api_request('POST', assoc_url, token, json={"inputs": assoc_inputs})
        print("Note associated with deal.")

        print("HubSpot sync complete.")
        return True

    except Exception as e:
        print(f"HubSpot sync error: {e}")
        return False


def sync_to_google_drive(pdf_content, filename, company_name, document_type, doc_status, sa_key_json, shared_drive_id, workspace_name):
    """
    Uploads the PDF to Google Drive in the correct folder structure.
    Folder structure: PandaDoc/{workspace}/{company_name}/{document_type}/{status}/
    """
    status_display = format_status(doc_status)
    # Capitalize workspace name for folder display (e.g., "legal" -> "Legal")
    workspace_display = workspace_name.capitalize() if workspace_name and workspace_name != "default" else "General"
    print(f"Syncing to Google Drive: PandaDoc/{workspace_display}/{company_name}/{document_type}/{status_display}/{filename}")
    try:
        if isinstance(sa_key_json, str):
            print("Using service account key as string (GCP mode)...")
            creds_dict = json.loads(sa_key_json)
        else:
            print("Using service account key as object (Local mode)...")
            creds_dict = sa_key_json

        creds = service_account.Credentials.from_service_account_info(creds_dict)
        drive_service = build('drive', 'v3', credentials=creds)

        # 1. Find/Create "PandaDoc" Base Folder
        print("Finding/Creating base folder: PandaDoc")
        base_folder_id = get_or_create_drive_folder(drive_service, "PandaDoc", shared_drive_id, is_shared_drive=True)

        # 2. Find/Create Workspace Folder (Legal, HR, Sales, etc.)
        print(f"Finding/Creating workspace folder: {workspace_display}")
        workspace_folder_id = get_or_create_drive_folder(drive_service, workspace_display, base_folder_id)

        # 3. Find/Create Company Folder
        print(f"Finding/Creating company folder: {company_name}")
        company_folder_id = get_or_create_drive_folder(drive_service, company_name, workspace_folder_id)

        # 4. Find/Create Document Type Folder
        print(f"Finding/Creating doctype folder: {document_type}")
        doctype_folder_id = get_or_create_drive_folder(drive_service, document_type, company_folder_id)

        # 5. Find/Create Status Folder
        print(f"Finding/Creating status folder: {status_display}")
        status_folder_id = get_or_create_drive_folder(drive_service, status_display, doctype_folder_id)

        # 6. Upload the file
        file_metadata = {
            'name': filename,
            'parents': [status_folder_id]
        }
        media = MediaInMemoryUpload(pdf_content, mimetype='application/pdf', resumable=True)

        file = drive_service.files().create(
            body=file_metadata,
            media_body=media,
            supportsAllDrives=True,
            fields='id'
        ).execute()

        print(f"Google Drive upload successful. File ID: {file.get('id')}")
        return True

    except Exception as e:
        print(f"Google Drive sync error: {e}")
        return False


def get_or_create_drive_folder(service, folder_name, parent_id, is_shared_drive=False):
    """Helper function to find a folder or create it if it doesn't exist."""
    safe_folder_name = folder_name.replace("'", "").replace("\\", "").replace("/", "")
    if not safe_folder_name:
        safe_folder_name = "Uncategorized"

    query = f"mimeType='application/vnd.google-apps.folder' and name='{safe_folder_name}' and '{parent_id}' in parents and trashed=false"

    list_params = {
        'q': query,
        'fields': 'files(id, name)',
        'supportsAllDrives': True,
        'includeItemsFromAllDrives': True
    }

    if is_shared_drive:
        list_params['driveId'] = parent_id
        list_params['corpora'] = 'drive'
    else:
        list_params['corpora'] = 'allDrives'

    response = service.files().list(**list_params).execute()
    items = response.get('files', [])

    if not items:
        print(f"Creating folder: {safe_folder_name} inside {parent_id}")
        file_metadata = {
            'name': safe_folder_name,
            'mimeType': 'application/vnd.google-apps.folder',
            'parents': [parent_id]
        }
        folder = service.files().create(
            body=file_metadata,
            supportsAllDrives=True,
            fields='id'
        ).execute()
        return folder.get('id')
    else:
        print(f"Found existing folder: {safe_folder_name}")
        return items[0].get('id')