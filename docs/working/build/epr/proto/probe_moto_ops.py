"""Which EPR-relevant operations does the installed moto implement? (backend method introspection, no AWS)"""
import moto
from moto.organizations.models import OrganizationsBackend
from moto.ssoadmin.models import SSOAdminBackend
from moto.identitystore.models import IdentityStoreBackend
want = {
  OrganizationsBackend: ["list_roots", "list_organizational_units_for_parent", "list_accounts_for_parent", "list_parents",
                         "list_policies_for_target", "describe_policy", "list_targets_for_policy",
                         "list_delegated_administrators", "describe_effective_policy"],
  SSOAdminBackend: ["list_instances", "describe_instance", "list_permission_sets", "describe_permission_set",
                    "list_managed_policies_in_permission_set", "list_customer_managed_policy_references_in_permission_set",
                    "get_inline_policy_for_permission_set", "get_permissions_boundary_for_permission_set",
                    "list_permission_sets_provisioned_to_account", "list_accounts_for_provisioned_permission_set",
                    "list_account_assignments", "describe_instance_access_control_attribute_configuration"],
  IdentityStoreBackend: ["list_users", "list_groups", "list_group_memberships", "describe_user", "get_user_id"],
}
print("moto", moto.__version__)
for cls, ops in want.items():
    print(cls.__name__, {op: hasattr(cls, op) for op in ops})
try:
    import moto.backends as mb
    print("account-access backend:", "account-access" in str(mb.list_of_moto_modules()) if hasattr(mb, "list_of_moto_modules") else "n/a")
except Exception as e:
    print("backends probe:", type(e).__name__)
