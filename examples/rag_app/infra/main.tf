# SYNTHETIC FIXTURE - declared infrastructure for the sample RAG app.
# privacy-agent reads this as *declared* configuration only; it never runs terraform
# and never treats this file as the deployed state.

variable "region" {
  type    = string
  default = "eu-central-1"
}

provider "aws" {
  region = var.region
}

# Exports of support tickets (contains contact details per the scope profile).
resource "aws_s3_bucket" "ticket_exports" {
  bucket = "synthetic-ticket-exports"
}

resource "aws_s3_bucket_public_access_block" "ticket_exports" {
  bucket                  = aws_s3_bucket.ticket_exports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "ticket_exports" {
  bucket = aws_s3_bucket.ticket_exports.id
  rule {
    id     = "expire-exports"
    status = "Enabled"
    expiration {
      days = 90
    }
  }
}

# Known issue: no retention_in_days, so logs never expire.
resource "aws_cloudwatch_log_group" "assistant" {
  name = "/synthetic/assistant"
}
