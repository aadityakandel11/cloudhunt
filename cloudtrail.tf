# cloudtrail.tf
# Creates an S3 bucket for log storage and a CloudTrail trail that writes to it.

# A unique suffix so the bucket name doesn't collide with anyone else's
# (S3 bucket names are GLOBALLY unique across all AWS accounts).
resource "random_id" "suffix" {
  byte_length = 4
}

# 1. The S3 bucket that will store CloudTrail logs.
resource "aws_s3_bucket" "trail_logs" {
  bucket        = "cloudhunt-trail-logs-${random_id.suffix.hex}"
  force_destroy = true   # lets `terraform destroy` empty + delete it cleanly
}

# 2. A bucket policy granting CloudTrail permission to write logs here.
#    CloudTrail won't deliver logs unless the bucket explicitly allows it.
resource "aws_s3_bucket_policy" "trail_policy" {
  bucket = aws_s3_bucket.trail_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail_logs.arn
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail_logs.arn}/*"
        Condition = {
          StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" }
        }
      }
    ]
  })
}

# 3. The CloudTrail trail itself — records account activity into the bucket.
resource "aws_cloudtrail" "main" {
  name                          = "cloudhunt-trail"
  s3_bucket_name                = aws_s3_bucket.trail_logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true

  depends_on = [aws_s3_bucket_policy.trail_policy]
}