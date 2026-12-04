terraform {
  required_version = ">= 1.6.0"

  required_providers {
    okta = {
      source  = "okta/okta"
      version = "~> 6.15"
    }
  }

  # State holds the OIDC client secret, so it lives in an Azure Storage container, not on local disk.
  # Partial configuration: the account details come from backend.hcl (see backend.hcl.example):
  #   terraform init -backend-config=backend.hcl
  backend "azurerm" {
    use_azuread_auth = true # authenticate with your Entra ID sign-in (az login), not a storage account key
  }
}
