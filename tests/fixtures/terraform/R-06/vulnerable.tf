resource "aws_db_instance" "demo_rds" {
  identifier          = "iacsentinel-rds-r06"
  allocated_storage   = 20
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  storage_encrypted   = false
  skip_final_snapshot = true
}
