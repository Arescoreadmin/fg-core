# Non-sensitive identifiers the migrator configuration needs (C2.3B/C2.3C).

output "register_table_name" {
  value = aws_dynamodb_table.register.name
}

output "register_writer_role_arn" {
  value = aws_iam_role.register_writer.arn
}

output "anchor_bucket_name" {
  value = aws_s3_bucket.anchor.bucket
}

output "anchor_writer_role_arn" {
  value = aws_iam_role.anchor_writer.arn
}

output "anchor_retention" {
  value = {
    mode = var.retention_mode
    days = var.retention_days
  }
}
