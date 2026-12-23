# cipherrun_client.CredentialsApi

All URIs are relative to *http://localhost:8080*

Method | HTTP request | Description
------------- | ------------- | -------------
[**create_credential**](CredentialsApi.md#create_credential) | **POST** /api/v1/credentials | Create a credential and return its one-time plaintext secret.
[**list_credentials**](CredentialsApi.md#list_credentials) | **GET** /api/v1/credentials | List credentials without exposing secret hashes.
[**revoke_credential**](CredentialsApi.md#revoke_credential) | **POST** /api/v1/credentials/{key_id}/revoke | Revoke a credential immediately.
[**rotate_credential**](CredentialsApi.md#rotate_credential) | **POST** /api/v1/credentials/{key_id}/rotate | Rotate a credential secret. The previous secret is invalid immediately. A revoked credential cannot be rotated: revocation is permanent.


# **create_credential**
> CredentialSecretResponse create_credential(create_credential_request, field_validation=field_validation)

Create a credential and return its one-time plaintext secret.

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.create_credential_request import CreateCredentialRequest
from cipherrun_client.models.credential_secret_response import CredentialSecretResponse
from cipherrun_client.rest import ApiException
from pprint import pprint

# Defining the host is optional and defaults to http://localhost:8080
# See configuration.py for a list of all supported configuration parameters.
configuration = cipherrun_client.Configuration(
    host = "http://localhost:8080"
)

# The client must configure the authentication and authorization parameters
# in accordance with the API server security policy.
# Examples for each auth method are provided below, use the example that
# satisfies your auth use case.

# Configure API key authorization: api_key
configuration.api_key['api_key'] = os.environ["API_KEY"]

# Uncomment below to setup prefix (e.g. Bearer) for API key, if needed
# configuration.api_key_prefix['api_key'] = 'Bearer'

# Configure Bearer authorization: bearer
configuration = cipherrun_client.Configuration(
    access_token = os.environ["BEARER_TOKEN"]
)

# Enter a context with an instance of the API client
with cipherrun_client.ApiClient(configuration) as api_client:
    # Create an instance of the API class
    api_instance = cipherrun_client.CredentialsApi(api_client)
    create_credential_request = cipherrun_client.CreateCredentialRequest() # CreateCredentialRequest | 
    field_validation = 'Strict' # str | How unknown request-body fields are handled: `Warn` (default) accepts the request and reports each one in a `Warning: 299` header and a `warnings` array; `Strict` rejects the request with 400; `Ignore` drops them silently. Any other value is rejected with 400. (optional)

    try:
        # Create a credential and return its one-time plaintext secret.
        api_response = api_instance.create_credential(create_credential_request, field_validation=field_validation)
        print("The response of CredentialsApi->create_credential:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling CredentialsApi->create_credential: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **create_credential_request** | [**CreateCredentialRequest**](CreateCredentialRequest.md)|  | 
 **field_validation** | **str**| How unknown request-body fields are handled: &#x60;Warn&#x60; (default) accepts the request and reports each one in a &#x60;Warning: 299&#x60; header and a &#x60;warnings&#x60; array; &#x60;Strict&#x60; rejects the request with 400; &#x60;Ignore&#x60; drops them silently. Any other value is rejected with 400. | [optional] 

### Return type

[**CredentialSecretResponse**](CredentialSecretResponse.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**201** | Credential created |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**400** | Invalid key_id, principal_id, tenant_id or expiry; or Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;); or Request body is not valid JSON (error code &#x60;MALFORMED_JSON&#x60;) |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**403** | The API key lacks Admin permission |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**409** | A credential with this key_id already exists |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**413** | Request body larger than the server&#39;s &#x60;max_body_size&#x60; (error code &#x60;PAYLOAD_TOO_LARGE&#x60;); sent with &#x60;Connection: close&#x60;, as the unread body ends the connection |  -  |
**415** | Missing &#x60;Content-Type: application/json&#x60; header (error code &#x60;UNSUPPORTED_MEDIA_TYPE&#x60;) |  -  |
**422** | Request body does not match the request schema, e.g. a missing field or wrong type (error code &#x60;INVALID_BODY&#x60;) |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **list_credentials**
> List[CredentialView] list_credentials()

List credentials without exposing secret hashes.

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.credential_view import CredentialView
from cipherrun_client.rest import ApiException
from pprint import pprint

# Defining the host is optional and defaults to http://localhost:8080
# See configuration.py for a list of all supported configuration parameters.
configuration = cipherrun_client.Configuration(
    host = "http://localhost:8080"
)

# The client must configure the authentication and authorization parameters
# in accordance with the API server security policy.
# Examples for each auth method are provided below, use the example that
# satisfies your auth use case.

# Configure API key authorization: api_key
configuration.api_key['api_key'] = os.environ["API_KEY"]

# Uncomment below to setup prefix (e.g. Bearer) for API key, if needed
# configuration.api_key_prefix['api_key'] = 'Bearer'

# Configure Bearer authorization: bearer
configuration = cipherrun_client.Configuration(
    access_token = os.environ["BEARER_TOKEN"]
)

# Enter a context with an instance of the API client
with cipherrun_client.ApiClient(configuration) as api_client:
    # Create an instance of the API class
    api_instance = cipherrun_client.CredentialsApi(api_client)

    try:
        # List credentials without exposing secret hashes.
        api_response = api_instance.list_credentials()
        print("The response of CredentialsApi->list_credentials:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling CredentialsApi->list_credentials: %s\n" % e)
```



### Parameters

This endpoint does not need any parameter.

### Return type

[**List[CredentialView]**](CredentialView.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | Credential metadata |  -  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**403** | The API key lacks Admin permission |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **revoke_credential**
> CredentialView revoke_credential(key_id)

Revoke a credential immediately.

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.credential_view import CredentialView
from cipherrun_client.rest import ApiException
from pprint import pprint

# Defining the host is optional and defaults to http://localhost:8080
# See configuration.py for a list of all supported configuration parameters.
configuration = cipherrun_client.Configuration(
    host = "http://localhost:8080"
)

# The client must configure the authentication and authorization parameters
# in accordance with the API server security policy.
# Examples for each auth method are provided below, use the example that
# satisfies your auth use case.

# Configure API key authorization: api_key
configuration.api_key['api_key'] = os.environ["API_KEY"]

# Uncomment below to setup prefix (e.g. Bearer) for API key, if needed
# configuration.api_key_prefix['api_key'] = 'Bearer'

# Configure Bearer authorization: bearer
configuration = cipherrun_client.Configuration(
    access_token = os.environ["BEARER_TOKEN"]
)

# Enter a context with an instance of the API client
with cipherrun_client.ApiClient(configuration) as api_client:
    # Create an instance of the API class
    api_instance = cipherrun_client.CredentialsApi(api_client)
    key_id = 'key_id_example' # str | Credential identifier

    try:
        # Revoke a credential immediately.
        api_response = api_instance.revoke_credential(key_id)
        print("The response of CredentialsApi->revoke_credential:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling CredentialsApi->revoke_credential: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **key_id** | **str**| Credential identifier | 

### Return type

[**CredentialView**](CredentialView.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | Credential revoked |  -  |
**400** | Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;) |  -  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**403** | The API key lacks Admin permission |  -  |
**404** | Credential not found |  -  |
**409** | Last active administrator credential |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **rotate_credential**
> CredentialSecretResponse rotate_credential(key_id, rotate_credential_request, field_validation=field_validation)

Rotate a credential secret. The previous secret is invalid immediately. A revoked credential cannot be rotated: revocation is permanent.

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.credential_secret_response import CredentialSecretResponse
from cipherrun_client.models.rotate_credential_request import RotateCredentialRequest
from cipherrun_client.rest import ApiException
from pprint import pprint

# Defining the host is optional and defaults to http://localhost:8080
# See configuration.py for a list of all supported configuration parameters.
configuration = cipherrun_client.Configuration(
    host = "http://localhost:8080"
)

# The client must configure the authentication and authorization parameters
# in accordance with the API server security policy.
# Examples for each auth method are provided below, use the example that
# satisfies your auth use case.

# Configure API key authorization: api_key
configuration.api_key['api_key'] = os.environ["API_KEY"]

# Uncomment below to setup prefix (e.g. Bearer) for API key, if needed
# configuration.api_key_prefix['api_key'] = 'Bearer'

# Configure Bearer authorization: bearer
configuration = cipherrun_client.Configuration(
    access_token = os.environ["BEARER_TOKEN"]
)

# Enter a context with an instance of the API client
with cipherrun_client.ApiClient(configuration) as api_client:
    # Create an instance of the API class
    api_instance = cipherrun_client.CredentialsApi(api_client)
    key_id = 'key_id_example' # str | Credential identifier
    rotate_credential_request = cipherrun_client.RotateCredentialRequest() # RotateCredentialRequest | 
    field_validation = 'Strict' # str | How unknown request-body fields are handled: `Warn` (default) accepts the request and reports each one in a `Warning: 299` header and a `warnings` array; `Strict` rejects the request with 400; `Ignore` drops them silently. Any other value is rejected with 400. (optional)

    try:
        # Rotate a credential secret. The previous secret is invalid immediately. A revoked credential cannot be rotated: revocation is permanent.
        api_response = api_instance.rotate_credential(key_id, rotate_credential_request, field_validation=field_validation)
        print("The response of CredentialsApi->rotate_credential:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling CredentialsApi->rotate_credential: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **key_id** | **str**| Credential identifier | 
 **rotate_credential_request** | [**RotateCredentialRequest**](RotateCredentialRequest.md)|  | 
 **field_validation** | **str**| How unknown request-body fields are handled: &#x60;Warn&#x60; (default) accepts the request and reports each one in a &#x60;Warning: 299&#x60; header and a &#x60;warnings&#x60; array; &#x60;Strict&#x60; rejects the request with 400; &#x60;Ignore&#x60; drops them silently. Any other value is rejected with 400. | [optional] 

### Return type

[**CredentialSecretResponse**](CredentialSecretResponse.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | Credential rotated |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**400** | Invalid expiry; or Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;); or Request body is not valid JSON (error code &#x60;MALFORMED_JSON&#x60;) |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**403** | The API key lacks Admin permission |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**404** | Credential not found |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**409** | The credential is revoked; revocation is permanent |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**413** | Request body larger than the server&#39;s &#x60;max_body_size&#x60; (error code &#x60;PAYLOAD_TOO_LARGE&#x60;); sent with &#x60;Connection: close&#x60;, as the unread body ends the connection |  -  |
**415** | Missing &#x60;Content-Type: application/json&#x60; header (error code &#x60;UNSUPPORTED_MEDIA_TYPE&#x60;) |  -  |
**422** | Request body does not match the request schema, e.g. a missing field or wrong type (error code &#x60;INVALID_BODY&#x60;) |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

