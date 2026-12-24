resource "aws_kms_key" "this" {
  description             = "Cordon envelope encryption for secrets, Postgres, and Redis"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_kms_alias" "this" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.this.key_id
}
