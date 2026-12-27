# Normalize a Keycloak realm representation for drift comparison.
# Removes generated identifiers, generated signing keys, and secret values,
# then sorts collections that Keycloak may return in arbitrary order.
def org_role_names: ["manage-organizations", "query-organizations", "view-organizations"];

def strip_generated_ids:
  walk(if type == "object"
       then del(.id, .internalId, .containerId, .flowId)
       else . end);

def sort_protocol_mappers:
  if .protocolMappers then .protocolMappers |= sort_by(.name) else . end;

def sort_role_composites:
  if .composites?.realm then .composites.realm |= sort else . end
  | if .composites?.client then .composites.client |= map_values(sort) else . end;

del(.id, .notBefore, .keycloakVersion)
| del(.supportedLocales)
| .components |= del(.["org.keycloak.keys.KeyProvider"])
| if .smtpServer then .smtpServer |= (del(.password) | if .user? == "" then del(.user) else . end) else . end
| if .identityProviders then .identityProviders |= map(.config |= (
      del(.clientSecret)
      | if (.clientId // "") == "" then del(.clientId) else . end
    )) else . end
| if .clients then .clients |= map(del(.secret)) else . end
| strip_generated_ids
| if .roles.realm then .roles.realm |= (sort_by(.name) | map(sort_role_composites)) else . end
| if .roles.client then .roles.client |= map_values(sort_by(.name) | map(sort_role_composites)) else . end
| if .roles.client then .roles.client["realm-management"]? |= map(select(.name as $n | (org_role_names | index($n)) == null)) else . end
| if .roles then .roles |= walk(if type == "object" and has("composites") and (.composites | type == "object") and (.composites | has("client"))
      then .composites.client |= map_values(map(select(. as $n | (org_role_names | index($n)) == null)))
      else . end) else . end
| if .clients then .clients |= (map(
      (if .attributes then .attributes |= del(.["client.secret.creation.time"]) else . end)
      | (if .defaultClientScopes then .defaultClientScopes |= (map(select(. != "kc-admin-api")) | sort) else . end)
      | (if .optionalClientScopes then .optionalClientScopes |= (map(select(. != "kc-admin-api")) | sort) else . end)
      | sort_protocol_mappers
      | if (.attributes?["post.logout.redirect.uris"] // "") == "+"
        then .attributes |= del(.["post.logout.redirect.uris"]) else . end
    ) | sort_by(.clientId)) else . end
| if .clientScopes then .clientScopes |= (map(select(.name != "kc-admin-api" and .name != "AuthnContextClassRef")) | map(if .attributes then .attributes |= (if .["consent.screen.text"] == "" then del(.["consent.screen.text"]) else . end) else . end) | sort_by(.name) | map(sort_protocol_mappers)) else . end
| if .identityProviders then .identityProviders |= sort_by(.alias) else . end
| if .identityProviderMappers then .identityProviderMappers |= sort_by(.name) else . end
| if .defaultDefaultClientScopes then .defaultDefaultClientScopes |= (map(select(. != "AuthnContextClassRef")) | sort) else . end
| if .defaultOptionalClientScopes then .defaultOptionalClientScopes |= (map(select(. != "AuthnContextClassRef")) | sort) else . end
| if .scopeMappings then .scopeMappings |= (sort_by(.clientScope) | map(if .roles then .roles |= sort else . end)) else . end
| if .clientScopeMappings then .clientScopeMappings |= map_values((sort_by(.client) | map(if .roles then .roles |= sort else . end))) else . end
| if .authenticationFlows then .authenticationFlows |= (sort_by(.alias) | map(
      if .authenticationExecutions
      then .authenticationExecutions |= sort_by(.priority, .authenticator, .flowAlias)
      else . end)) else . end
| if .authenticatorConfig then .authenticatorConfig |= sort_by(.alias) else . end
| if .requiredActions then .requiredActions |= (map(select(.alias != "idp_link")) | sort_by(.alias) | map(del(.priority))) else . end
| if .components then .components |= with_entries(
      .value |= (map(select(.providerId != "default-roles" and .providerId != "scope"))
        | map(.config |= with_entries(.value |= (if type == "array" then sort else . end)))
        | sort_by(.name, .providerId, .subType))
    ) else . end
