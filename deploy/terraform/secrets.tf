resource "aws_secretsmanager_secret" "runtime" {
  name       = "${var.name}/runtime"
  kms_key_id = aws_kms_key.this.arn
}

resource "aws_secretsmanager_secret_version" "runtime" {
  secret_id = aws_secretsmanager_secret.runtime.id
  secret_string = jsonencode({
    CORDON_INTERNAL_TOKEN = var.internal_token
    CORDON_OPERATOR_TOKEN = var.operator_token
    CORDON_CLIENT_API_KEY = var.client_api_key
    CORDON_VAULT_KEY      = var.vault_key
    CORDON_CANARY_SECRET  = var.canary_secret
    CORDON_SESSION_SECRET = var.session_secret
  })
}

resource "aws_iam_role_policy" "execution_secrets" {
  name = "${var.name}-execution-secrets"
  role = aws_iam_role.execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "kms:Decrypt"
        ]
        Resource = [
          aws_secretsmanager_secret.runtime.arn,
          aws_kms_key.this.arn
        ]
      }
    ]
  })
}
