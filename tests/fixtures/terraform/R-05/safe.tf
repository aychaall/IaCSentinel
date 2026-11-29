resource "aws_db_instance" "demo_rds" {
  identifier          = "iacsentinel-rds-r05"
  allocated_storage   = 20
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  publicly_accessible = false
  skip_final_snapshot = true
}
