output "repository_url" {
  description = "URL to push images to"
  value       = aws_ecr_repository.this.repository_url
}

output "ecr_repository_url" {
  value = module.ecr.repository_url
}