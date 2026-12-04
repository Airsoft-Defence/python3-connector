# Airsoft Defence API endpoint reference for Python

The Python client provides named methods for the 86 API routes below. Paths are relative to the selected API base, which normally ends in `/api`. See the [Airsoft Defence API documentation](https://airsoft-defence.co.uk/api) for payloads, permissions, and response fields, and the [SDK README](README.md) for authentication.

- Pass the printed hexadecimal member ID as a string to `player_status_by_member_id()`. To resolve a scanned card UUID and retrieve the printed member ID, call `search_players({"id": uuid})` and require an exact, unambiguous match before calling `player_status()` with the returned record ID.
- List methods with filters take a dictionary. Write methods with variable fields use a dictionary with the API's documented JSON keys.
- Site, store and player photo methods take a local path as a string or `Path` and send a multipart `photo` field.
- OAuth client management requires the managing user's Sanctum token. Hosted retailer redemption uses the original PKCE verifier and one-time approval proof.

| HTTP | API path | Python methods |
| --- | --- | --- |
| GET | `/ping` | `ping` |
| POST | `/login` | `login` |
| POST | `/two-factor/verify` | `verify_two_factor` |
| POST | `/two-factor/recovery` | `recover_two_factor` |
| GET | `/session-check` | `session_check` |
| GET | `/user` | `current_user` |
| POST | `/oauth/clients` | `register_oauth_client` |
| POST | `/oauth/token` | `client_credentials`, `exchange_authorization_code`, `refresh_oauth_token` |
| GET | `/users/details` | `user_details` |
| GET | `/sites` | `list_sites` |
| GET | `/sites/{siteId}` | `get_site` |
| GET | `/stores` | `list_stores` |
| GET | `/stores/{storeId}` | `get_store` |
| GET | `/games` | `list_games` |
| GET | `/games/{gameId}` | `get_game` |
| GET | `/players/{playerId}/status` | `player_status` |
| POST | `/games/checkin/{siteId}/{userId}` | `check_in_player` |
| POST | `/games/self-checkin/{siteId}` | `self_check_in` |
| GET | `/legal/versions` | `legal_versions` |
| GET | `/legal/terms` | `terms_of_service` |
| GET | `/legal/privacy` | `privacy_policy` |
| POST | `/legal/accept` | `accept_legal_documents` |
| GET | `/audits` | `list_audits` |
| GET | `/roles` | `list_roles` |
| GET | `/roles/{roleId}` | `get_role` |
| PUT | `/roles/{roleId}` | `update_role` |
| POST | `/roles/assign/{userId}/{roleId}` | `assign_role` |
| POST | `/roles/assign/{userId}` | `replace_user_roles` |
| POST | `/sites` | `create_site` |
| GET | `/sites/count` | `site_count` |
| PUT | `/sites/{siteId}` | `update_site` |
| POST | `/sites/{siteId}/photo` | `upload_site_photo` |
| POST | `/sites/{siteId}/attach-user/{userId}` | `attach_user_to_site` |
| POST | `/sites/{siteId}/remove-user/{userId}` | `remove_user_from_site` |
| GET | `/sites/{siteId}/history` | `site_history` |
| POST | `/stores` | `create_store` |
| GET | `/stores/count` | `store_count` |
| POST | `/stores/{storeId}/photo` | `upload_store_photo` |
| POST | `/stores/{storeId}/attach-user/{userId}` | `attach_user_to_store` |
| POST | `/stores/{storeId}/remove-user/{userId}` | `remove_user_from_store` |
| GET | `/users` | `list_users` (disabled, HTTP 400 with "User ID is required.") |
| GET | `/users/{userId}` | `get_user` |
| POST | `/users/password` | `change_password` |
| GET | `/games/count` | `game_count` |
| POST | `/penalty-points` | `issue_penalty_point` |
| PUT | `/penalty-points/{penaltyPointId}` | `update_penalty_point` |
| POST | `/penalty-points/{penaltyPointId}/revoke` | `revoke_penalty_point` |
| POST | `/penalty-points/{penaltyPointId}/reinstate` | `reinstate_penalty_point` |
| GET | `/penalty-point-types` | `list_penalty_point_types` |
| GET | `/metrics` | `get_metrics` |
| GET | `/payments/active/{userId}` | `has_active_payment` |
| GET | `/payments/amount` | `get_payment_amount` |
| POST | `/payments/process` | `process_payment` |
| GET | `/payments/status/{paymentId}` | `get_payment_status` |
| POST | `/payments/failed/{paymentId}` | `mark_payment_failed` |
| GET | `/players` | `list_players` (disabled, HTTP 400 with "Member ID is required.") |
| POST | `/players` | `create_player` |
| GET | `/players/count` | `player_count` |
| POST | `/players/search` | `search_player` |
| POST | `/players/search-list` | `search_players` |
| GET | `/players/{playerId}` | `get_player` |
| PUT | `/players/{playerId}` | `update_player` |
| POST | `/players/{playerId}/validate` | `validate_player` |
| POST | `/players/{playerId}/site-sponsored-renewal` | `site_sponsored_renewal` |
| POST | `/players/{playerId}/photo` | `upload_player_photo` |
| GET | `/police-holds/{playerId}` | `list_police_holds` |
| POST | `/police-holds` | `create_police_hold` |
| PUT | `/police-holds/{policeHoldId}` | `update_police_hold` |
| DELETE | `/police-holds/{policeHoldId}` | `delete_police_hold` |
| POST | `/police-holds/{policeHoldId}/lift` | `lift_police_hold` |
| POST | `/player-lookup/otp` | `generate_lookup_otp` |
| POST | `/player-lookup/request` | `request_player_lookup_access` |
| GET | `/player-lookup/pending` | `list_pending_lookup_requests` |
| GET | `/player-lookup/{lookupAccessId}/status` | `get_player_lookup_status` |
| POST | `/player-lookup/{lookupAccessId}/decision` | `decide_player_lookup_request` |
| POST | `/player-lookup/{lookupAccessId}/signal-away` | `signal_player_lookup_requester_away` |
| GET | `/profile` | `get_profile` |
| PUT | `/profile` | `update_profile` |
| POST | `/uri/search` | `search_uri` |
| POST | `/integrations/store/connections` | `start_store_connection` |
| POST | `/integrations/store/connections/{attemptId}/redeem` | `redeem_store_connection` |
| GET | `/oauth/clients` | `list_oauth_clients` |
| GET | `/oauth/clients/{clientId}` | `get_oauth_client` |
| PUT | `/oauth/clients/{clientId}` | `update_oauth_client` |
| DELETE | `/oauth/clients/{clientId}` | `revoke_oauth_client` |
| GET | `/oauth/available-scopes` | `get_available_oauth_scopes` |
