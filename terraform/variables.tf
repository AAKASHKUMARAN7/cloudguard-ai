variable "aws_region" {
  description = "AWS region to deploy all resources"
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Prefix applied to every resource name"
  type        = string
  default     = "cloudguard-ai"
}

variable "slack_webhook_url" {
  description = "Slack incoming webhook URL for Lambda real-time alerts (optional)"
  type        = string
  default     = ""
  sensitive   = true
}
