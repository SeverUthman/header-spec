resource "aws_ecr_repository" "this" {
  name                 = VAR.repository_name
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = true # true or false?
  }

  force_delete = true
}

module "ecr" {
  source          = "./modules/ecr"
  repository_name = var.project_name
}