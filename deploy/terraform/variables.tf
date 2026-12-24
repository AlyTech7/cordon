variable "aws_region" {
  type        = string
  description = "AWS region for the Cordon stack."
  default     = "eu-west-1"
}

variable "name" {
  type        = string
  description = "Name prefix for AWS resources."
  default     = "cordon"
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "gateway_image" {
  type        = string
  description = "Container image for the Cordon gateway."
}

variable "control_plane_image" {
  type        = string
  description = "Container image for the Cordon control plane."
}

variable "dashboard_image" {
  type        = string
  description = "Container image for the Cordon SOC dashboard."
}

variable "desired_count" {
  type    = number
  default = 2
}

variable "internal_token" {
  type      = string
  sensitive = true
}

variable "vault_key" {
  type      = string
  sensitive = true
}

variable "canary_secret" {
  type      = string
  sensitive = true
}

variable "operator_token" {
  type      = string
  sensitive = true
}

variable "client_api_key" {
  type      = string
  sensitive = true
}

variable "session_secret" {
  type      = string
  sensitive = true
}

variable "acm_certificate_arn" {
  type        = string
  description = "ACM certificate ARN for the public HTTPS listener."
}
