resource "oci_ons_notification_topic" "default" {
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-findings"
  description    = "OCI Config Guard findings and operational alerts"
  freeform_tags  = var.freeform_tags
}

resource "oci_ons_subscription" "email" {
  for_each       = toset(compact([for email in var.notification_emails : trimspace(email)]))
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.default.id
  protocol       = "EMAIL"
  endpoint       = each.value
  freeform_tags  = var.freeform_tags
}

resource "oci_ons_subscription" "slack" {
  for_each       = toset(var.notification_slack_urls)
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.default.id
  protocol       = "SLACK"
  endpoint       = each.value
  freeform_tags  = var.freeform_tags
}
