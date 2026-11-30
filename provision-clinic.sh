#!/usr/bin/env bash
set -euo pipefail

echo "=================================================="
echo "    Argon Pipeline - Clinic Provisioning Wizard   "
echo "=================================================="

PROJECT_ID=$(gcloud config get-value project 2>/dev/null || echo "mercury-499921")
REGION="us-central1"
TEMPLATE_DIR="$HOME/_template-form"

if [ ! -d "$TEMPLATE_DIR" ]; then
  echo "Error: Master template directory not found at $TEMPLATE_DIR"
  exit 1
fi

# 1. Clinic Metadata
read -rp "Clinic Display Name (e.g. Summit Dental): " CLINIC_NAME
read -rp "Clinic Subdomain Slug (e.g. summit): " CLINIC_SLUG
read -rp "Client Website Domain(s) for CSP (e.g. https://www.summitdental.com;https://summitdental.com): " CLIENT_DOMAIN

# Sanitize slug
CLINIC_SLUG=$(echo "$CLINIC_SLUG" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9-')
SERVICE_NAME="${CLINIC_SLUG}-form"
CUSTOM_DOMAIN="${CLINIC_SLUG}.argonpipeline.com"
TARGET_DIR="$HOME/${SERVICE_NAME}"

if [ -d "$TARGET_DIR" ]; then
  echo "Error: Directory $TARGET_DIR already exists. Aborting."
  exit 1
fi

echo ""
echo "Creating instance at: $TARGET_DIR"
echo "Target domain: $CUSTOM_DOMAIN"
echo ""

# 2. Turnstile Setup
echo "--- Cloudflare Turnstile Configuration ---"
read -rp "Turnstile Site Key (public): " TURNSTILE_SITE_KEY
read -rsp "Turnstile Secret Key (hidden): " TURNSTILE_SECRET_KEY
echo ""

# 3. Mail Transport Selection
echo ""
echo "--- Mail Dispatch Mechanism ---"
echo "  1) Microsoft Graph API (Microsoft 365 / OAuth 2.0)"
echo "  2) PHPMailer SMTP (Google Workspace / Standard SMTP)"
read -rp "Select driver [1 or 2]: " DRIVER_CHOICE

# Helper function to create or update secrets safely
upsert_secret() {
  local secret_name="$1"
  local secret_value="$2"

  if gcloud secrets describe "$secret_name" --project="$PROJECT_ID" >/dev/null 2>&1; then
    local old_versions
    old_versions=$(gcloud secrets versions list "$secret_name" --project="$PROJECT_ID" --filter="state=ENABLED" --format="value(name)")
    printf "%s" "$secret_value" | gcloud secrets versions add "$secret_name" --data-file=- --project="$PROJECT_ID" >/dev/null
    for v in $old_versions; do
      gcloud secrets versions destroy "$v" --secret="$secret_name" --project="$PROJECT_ID" --quiet >/dev/null 2>&1 || true
    done
    echo "  Updated existing secret and destroyed old version(s): $secret_name"
  else
    printf "%s" "$secret_value" | gcloud secrets create "$secret_name" --data-file=- --replication-policy="automatic" --project="$PROJECT_ID" >/dev/null
    echo "  Created new secret: $secret_name"
  fi
}

TURNSTILE_SECRET_NAME="${SERVICE_NAME}-turnstile-secret"
echo ""
echo "Saving Turnstile secret in Secret Manager..."
upsert_secret "$TURNSTILE_SECRET_NAME" "$TURNSTILE_SECRET_KEY"

if [ "$DRIVER_CHOICE" = "1" ]; then
  MAIL_DRIVER="graph"
  echo ""
  echo "--- Microsoft Graph API Configuration ---"
  read -rp "Azure Tenant ID: " MS_TENANT_ID
  read -rp "Azure Client / App ID: " MS_CLIENT_ID
  read -rsp "Azure Client Secret (hidden): " MS_CLIENT_SECRET
  echo ""
  read -rp "Sender Mailbox (e.g. info@clinic.com): " SENDER_EMAIL
  read -rp "Recipient Address(es) (comma-separated): " RECIPIENT_EMAIL
  read -rp "BCC Address(es) (optional, press Enter to skip): " BCC_EMAIL
  read -rp "Non-PHI SEO Attribution Email [art@logicalthings.com] (enter 'none' to skip): " SEO_ATTRIBUTION_EMAIL
  SEO_ATTRIBUTION_EMAIL="${SEO_ATTRIBUTION_EMAIL:-art@logicalthings.com}"

  MAIL_SECRET_NAME="${SERVICE_NAME}-ms-secret"
  echo "Saving Azure Client Secret in Secret Manager..."
  upsert_secret "$MAIL_SECRET_NAME" "$MS_CLIENT_SECRET"

  # Use @ as delimiter so comma-separated emails and semicolon-separated domains pass safely
  ENV_VARS="^@^MAIL_DRIVER=graph@CLINIC_NAME=${CLINIC_NAME}@CLIENT_DOMAIN=${CLIENT_DOMAIN}@TURNSTILE_SITE_KEY=${TURNSTILE_SITE_KEY}@MS_TENANT_ID=${MS_TENANT_ID}@MS_CLIENT_ID=${MS_CLIENT_ID}@SENDER_EMAIL=${SENDER_EMAIL}@RECIPIENT_EMAIL=${RECIPIENT_EMAIL}"
  if [ -n "$BCC_EMAIL" ]; then
    ENV_VARS="${ENV_VARS}@BCC_EMAIL=${BCC_EMAIL}"
  fi
  if [ "$SEO_ATTRIBUTION_EMAIL" != "none" ] && [ -n "$SEO_ATTRIBUTION_EMAIL" ]; then
    ENV_VARS="${ENV_VARS}@SEO_ATTRIBUTION_EMAIL=${SEO_ATTRIBUTION_EMAIL}"
  fi
  SECRETS="MS_CLIENT_SECRET=${MAIL_SECRET_NAME}:latest,TURNSTILE_SECRET_KEY=${TURNSTILE_SECRET_NAME}:latest,DISCORD_WEBHOOK_URL=argon-discord-webhook:latest"

else
  MAIL_DRIVER="smtp"
  echo ""
  echo "--- Google Workspace / SMTP Configuration ---"
  read -rp "SMTP Host [smtp.gmail.com]: " SMTP_HOST
  SMTP_HOST="${SMTP_HOST:-smtp.gmail.com}"
  read -rp "SMTP Port [465]: " SMTP_PORT
  SMTP_PORT="${SMTP_PORT:-465}"
  read -rp "SMTP Username / User (e.g. contact@clinic.com): " SMTP_USER
  read -rsp "SMTP App Password (hidden): " SMTP_PASS
  echo ""
  read -rp "Sender Email [${SMTP_USER}]: " SENDER_EMAIL
  SENDER_EMAIL="${SENDER_EMAIL:-$SMTP_USER}"
  read -rp "Recipient Address(es) (comma-separated): " RECIPIENT_EMAIL
  read -rp "BCC Address(es) (optional, press Enter to skip): " BCC_EMAIL
  read -rp "Non-PHI SEO Attribution Email [art@logicalthings.com] (enter 'none' to skip): " SEO_ATTRIBUTION_EMAIL
  SEO_ATTRIBUTION_EMAIL="${SEO_ATTRIBUTION_EMAIL:-art@logicalthings.com}"

  MAIL_SECRET_NAME="${SERVICE_NAME}-smtp-pass"
  echo "Saving SMTP password in Secret Manager..."
  upsert_secret "$MAIL_SECRET_NAME" "$SMTP_PASS"

  ENV_VARS="^@^MAIL_DRIVER=smtp@CLINIC_NAME=${CLINIC_NAME}@CLIENT_DOMAIN=${CLIENT_DOMAIN}@TURNSTILE_SITE_KEY=${TURNSTILE_SITE_KEY}@SMTP_HOST=${SMTP_HOST}@SMTP_PORT=${SMTP_PORT}@SMTP_USER=${SMTP_USER}@SENDER_EMAIL=${SENDER_EMAIL}@RECIPIENT_EMAIL=${RECIPIENT_EMAIL}"
  if [ -n "$BCC_EMAIL" ]; then
    ENV_VARS="${ENV_VARS}@BCC_EMAIL=${BCC_EMAIL}"
  fi
  if [ "$SEO_ATTRIBUTION_EMAIL" != "none" ] && [ -n "$SEO_ATTRIBUTION_EMAIL" ]; then
    ENV_VARS="${ENV_VARS}@SEO_ATTRIBUTION_EMAIL=${SEO_ATTRIBUTION_EMAIL}"
  fi
  SECRETS="SMTP_PASS=${MAIL_SECRET_NAME}:latest,TURNSTILE_SECRET_KEY=${TURNSTILE_SECRET_NAME}:latest,DISCORD_WEBHOOK_URL=argon-discord-webhook:latest"
fi

# 4. Clone Template & Replace Placeholders
echo ""
echo "Cloning template files to $TARGET_DIR..."
cp -r "$TEMPLATE_DIR" "$TARGET_DIR"

# Replace placeholders in index.php
sed -i "s|{{CLINIC_NAME}}|${CLINIC_NAME}|g" "$TARGET_DIR/index.php"
sed -i "s|{{CLINIC_SLUG}}|${CLINIC_SLUG}|g" "$TARGET_DIR/index.php"

# Validate PHP syntax before deploying
while IFS= read -r -d '' php_file; do
  php -l "$php_file" > /dev/null
done < <(find "$TARGET_DIR" -maxdepth 2 -type f -name "*.php" -print0)

# 5. Build and Deploy Cloud Run Service
echo ""
echo "Deploying Cloud Run service: $SERVICE_NAME..."
gcloud run deploy "$SERVICE_NAME" \
  --source "$TARGET_DIR" \
  --project "$PROJECT_ID" \
  --region "$REGION" \
  --platform managed \
  --allow-unauthenticated \
  --service-account="ap-runtime@mercury-499921.iam.gserviceaccount.com" \
  --clear-base-image \
  --max-instances=3 \
  --set-env-vars="$ENV_VARS" \
  --set-secrets="$SECRETS"

# 6. Create Domain Mapping
echo ""
echo "Mapping domain: $CUSTOM_DOMAIN -> $SERVICE_NAME..."
gcloud beta run domain-mappings create \
  --service "$SERVICE_NAME" \
  --domain "$CUSTOM_DOMAIN" \
  --region "$REGION" \
  --project "$PROJECT_ID" || echo "Domain mapping command completed (may already exist)."

echo ""
echo "=================================================="
echo "           Clinic Provisioning Complete!          "
echo "=================================================="
echo "Service Name : $SERVICE_NAME"
echo "Custom Domain: https://$CUSTOM_DOMAIN"
echo ""
echo "1. DNS Requirement:"
echo "   Create a CNAME record at your DNS provider (Cloudflare):"
echo "   Type : CNAME"
echo "   Name : $CLINIC_SLUG"
echo "   Value: ghs.googlehosted.com."
echo "   Proxy: DNS Only (Gray Cloud)"
echo ""
echo "2. Dynamic WCAG 2.1 AA Iframe Embed Code for Client Website:"
cat << HTML
<iframe
  id="${CLINIC_SLUG}-form-iframe"
  src="https://${CUSTOM_DOMAIN}/"
  title="Contact Us - ${CLINIC_NAME}"
  style="width: 100%; max-width: 650px; height: 640px; border: 0; overflow: hidden; display: block; transition: height 0.15s ease;"
  scrolling="no"
  loading="lazy">
</iframe>

<script>
(function () {
  const iframe = document.getElementById('${CLINIC_SLUG}-form-iframe');
  if (!iframe) return;

  window.addEventListener('message', function (event) {
    if (event.origin !== 'https://${CUSTOM_DOMAIN}') return;
    if (!event.data || typeof event.data !== 'object') return;

    if (event.data.action === 'argonResize' && typeof event.data.height === 'number') {
      iframe.style.height = event.data.height + 'px';
    }
  });
})();
</script>
HTML
echo ""
if grep -q "# REGISTRY_ANCHOR" "$HOME/deploy-all.sh" 2>/dev/null; then
  sed -i "/# REGISTRY_ANCHOR/i \  \"${SERVICE_NAME}|\$HOME/${SERVICE_NAME}|https://${CUSTOM_DOMAIN}\"" "$HOME/deploy-all.sh"
  echo "3. Auto-registered in deploy-all.sh: [OK]"
else
  echo "3. deploy-all.sh anchor not found. Manually add: \"$SERVICE_NAME|\$HOME/$SERVICE_NAME|https://$CUSTOM_DOMAIN\""
fi

if [ -d "$HOME/.git" ]; then
  if ! grep -qxF "!/${SERVICE_NAME}/" "$HOME/.gitignore" 2>/dev/null; then
    sed -i "/!\/_template-form\//i !/${SERVICE_NAME}/" "$HOME/.gitignore"
  fi
  git -C "$HOME" add .gitignore deploy-all.sh "$SERVICE_NAME"
  if git -C "$HOME" commit -m "Add ${SERVICE_NAME} service and register in deploy-all.sh" >/dev/null 2>&1 && git -C "$HOME" push origin main >/dev/null 2>&1; then
    echo "4. Committed and pushed to Git (origin/main): [OK]"
  else
    echo "4. Git commit/push skipped or failed—run 'git status' in ~ to check."
  fi
fi
echo "=================================================="