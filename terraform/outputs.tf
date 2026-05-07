output "cloudtrail_bucket_name" {
  description = "S3 bucket that receives CloudTrail logs"
  value       = aws_s3_bucket.cloudtrail_logs.id
}

output "cloudtrail_trail_arn" {
  description = "CloudTrail trail ARN"
  value       = aws_cloudtrail.main.arn
}

output "lambda_function_name" {
  description = "Lambda function name"
  value       = aws_lambda_function.anomaly_detector.function_name
}

output "aws_region" {
  description = "Region where everything was deployed"
  value       = var.aws_region
}

output "next_steps" {
  description = "Copy these values into your .env file, then run: python main.py --aws"
  value = <<-EOT

    ── Add to your .env file ──────────────────────────────
    S3_BUCKET_NAME=${aws_s3_bucket.cloudtrail_logs.id}
    AWS_REGION=${var.aws_region}
    ──────────────────────────────────────────────────────
    Then run:  python main.py --aws
  EOT
}
