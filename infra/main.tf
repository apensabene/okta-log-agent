variable "app_base_url" {
  type        = string
  description = "Public base URL for OASIS, no trailing slash (e.g., https://oasis.onrender.com, or http://127.0.0.1:8000 for local testing)"

  validation {
    # The sign-in code and session cookie cross this URL, so only loopback addresses may use plain HTTP.
    condition     = can(regex("^(https://[^/?#\\s]+|http://(localhost|127\\.0\\.0\\.1)(:[0-9]+)?)$", var.app_base_url))
    error_message = "app_base_url must be an https:// origin (http:// is allowed only for localhost or 127.0.0.1), with no path, query, or fragment."
  }
}

# OIDC Web app that controls who can sign in to the OASIS web front end (app.py).
resource "okta_app_oauth" "oasis_web" {
  label          = "OASIS Log Agent"
  type           = "web"
  grant_types    = ["authorization_code"]
  redirect_uris  = ["${var.app_base_url}/auth/callback"]
  response_types = ["code"]
  issuer_mode    = "ORG_URL"

  # app.py sends client_id and client_secret in the token request body.
  token_endpoint_auth_method = "client_secret_post"
  # app.py always sends an S256 code challenge; make Okta reject any authorization request without one.
  pkce_required = true
}

output "oasis_oauth_client_id" {
  value = okta_app_oauth.oasis_web.client_id
}

output "oasis_oauth_client_secret" {
  value     = okta_app_oauth.oasis_web.client_secret
  sensitive = true
}
