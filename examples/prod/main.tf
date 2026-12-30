resource "aws_db_instance" "prod" {
  identifier          = "acme-prod"
  engine              = "postgres"
  endpoint            = "db.prod.internal:5432"
  publicly_accessible = false

  tags = {
    Environment = "prod"
  }
}
