# Normalize a Keycloak realm representation for drift comparison.
# Removes generated identifiers, generated signing keys, and secret values,
# then sorts collections that Keycloak may return in arbitrary order.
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
| .components |= del(.["org.keycloak.keys.KeyProvider"])
| if .identityProviders then .identityProviders |= map(.config |= (
      del(.clientSecret)
      | if (.clientId // "") == "" then del(.clientId) else . end
    )) else . end
| if .clients then .clients |= map(del(.secret)) else . end
| strip_generated_ids
| if .roles.realm then .roles.realm |= (sort_by(.name) | map(sort_role_composites)) else . end
| if .roles.client then .roles.client |= map_values(sort_by(.name) | map(sort_role_composites)) else . end
| if .clients then .clients |= (map(
      (if .attributes then .attributes |= del(.["client.secret.creation.time"]) else . end)
      | (if .defaultClientScopes then .defaultClientScopes |= sort else . end)
      | (if .optionalClientScopes then .optionalClientScopes |= sort else . end)
      | sort_protocol_mappers
      | if (.attributes?["post.logout.redirect.uris"] // "") == "+"
        then .attributes |= del(.["post.logout.redirect.uris"]) else . end
    ) | sort_by(.clientId)) else . end
| if .clientScopes then .clientScopes |= (sort_by(.name) | map(sort_protocol_mappers)) else . end
| if .identityProviders then .identityProviders |= sort_by(.alias) else . end
| if .identityProviderMappers then .identityProviderMappers |= sort_by(.name) else . end
| if .defaultDefaultClientScopes then .defaultDefaultClientScopes |= sort else . end
| if .defaultOptionalClientScopes then .defaultOptionalClientScopes |= sort else . end
| if .scopeMappings then .scopeMappings |= (sort_by(.clientScope) | map(if .roles then .roles |= sort else . end)) else . end
| if .clientScopeMappings then .clientScopeMappings |= map_values((sort_by(.client) | map(if .roles then .roles |= sort else . end))) else . end
| if .authenticationFlows then .authenticationFlows |= (sort_by(.alias) | map(
      if .authenticationExecutions
      then .authenticationExecutions |= sort_by(.priority, .authenticator, .flowAlias)
      else . end)) else . end
| if .authenticatorConfig then .authenticatorConfig |= sort_by(.alias) else . end
| if .requiredActions then .requiredActions |= sort_by(.alias) else . end
| if .components then .components |= with_entries(
      .value |= (map(
        .config |= with_entries(.value |= (if type == "array" then sort else . end))
      ) | sort_by(.name, .providerId, .subType))
    ) else . end
