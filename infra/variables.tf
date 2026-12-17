variable "aws_region" {
  description = "AWS region to deploy into"
  type        = string
  default     = "eu-west-2"
}

variable "project_name" {
  description = "Project name for tagging"
  type        = string
  default     = "header-spec"
}

variable "domain_name" {
  description = "Domain name for the project"
  type        = string
  default     = "sevuthman.com"
}

variable "subdomain" {
  description = "Subdomain for the project"
  type        = string
  default     = "tm"
}