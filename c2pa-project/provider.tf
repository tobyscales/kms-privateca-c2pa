terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.2"
    }
    null = {
      source  = "hashicorp/null"
      version = "~> 3.2"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.2"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.2"
    }
  }

  # --- Partial Backend Configuration ---
  # The bucket name will be supplied dynamically during initialization.
  backend "gcs" {
    prefix = "c2pa-signer/state"
  }
}


# This is your default provider, likely configured for a single region
provider "google" {
  project = var.project_id
  region  = var.regions[0]
}