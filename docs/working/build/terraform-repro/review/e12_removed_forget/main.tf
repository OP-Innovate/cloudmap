removed {
  from = terraform_data.pwpolicy
  lifecycle {
    destroy = false
  }
}
resource "terraform_data" "vpc" {
  input = "v"
}
