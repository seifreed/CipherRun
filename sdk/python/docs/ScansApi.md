# cipherrun_client.ScansApi

All URIs are relative to *http://localhost:8080*

Method | HTTP request | Description
------------- | ------------- | -------------
[**cancel_scan**](ScansApi.md#cancel_scan) | **DELETE** /api/v1/scan/{id} | Cancel a scan
[**create_scan**](ScansApi.md#create_scan) | **POST** /api/v1/scan | Create a new scan
[**create_stream_ticket**](ScansApi.md#create_stream_ticket) | **POST** /api/v1/scan/{id}/stream-ticket | 
[**get_scan_results**](ScansApi.md#get_scan_results) | **GET** /api/v1/scan/{id}/results | Get scan results
[**get_scan_status**](ScansApi.md#get_scan_status) | **GET** /api/v1/scan/{id} | Get scan status
[**websocket_handler**](ScansApi.md#websocket_handler) | **GET** /api/v1/scan/{id}/stream | WebSocket endpoint for scan progress


# **cancel_scan**
> CancelScanResponse cancel_scan(id)

Cancel a scan

Cancels a queued or running scan

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.cancel_scan_response import CancelScanResponse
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
    api_instance = cipherrun_client.ScansApi(api_client)
    id = 'id_example' # str | Scan ID

    try:
        # Cancel a scan
        api_response = api_instance.cancel_scan(id)
        print("The response of ScansApi->cancel_scan:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling ScansApi->cancel_scan: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **id** | **str**| Scan ID | 

### Return type

[**CancelScanResponse**](CancelScanResponse.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | Scan cancelled |  -  |
**400** | Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;) |  -  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**403** | The API key lacks User permission |  -  |
**404** | Scan not found |  -  |
**409** | The scan already finished (completed, failed or cancelled) and cannot be cancelled (error code &#x60;SCAN_ALREADY_FINISHED&#x60;) |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**500** | The stored scan job could not be read or cancelled (error code &#x60;INTERNAL_ERROR&#x60;) |  -  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **create_scan**
> ScanResponse create_scan(scan_request, field_validation=field_validation, idempotency_key=idempotency_key)

Create a new scan

Queues a new scan job and returns the scan ID

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.scan_request import ScanRequest
from cipherrun_client.models.scan_response import ScanResponse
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
    api_instance = cipherrun_client.ScansApi(api_client)
    scan_request = cipherrun_client.ScanRequest() # ScanRequest | 
    field_validation = 'Strict' # str | How unknown request-body fields are handled: `Warn` (default) accepts the request and reports each one in a `Warning: 299` header and a `warnings` array; `Strict` rejects the request with 400; `Ignore` drops them silently. Any other value is rejected with 400. (optional)
    idempotency_key = 'idempotency_key_example' # str | 1 to 128 visible ASCII characters. Repeating a request with the same key returns the scan it created instead of queueing another (optional)

    try:
        # Create a new scan
        api_response = api_instance.create_scan(scan_request, field_validation=field_validation, idempotency_key=idempotency_key)
        print("The response of ScansApi->create_scan:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling ScansApi->create_scan: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **scan_request** | [**ScanRequest**](ScanRequest.md)|  | 
 **field_validation** | **str**| How unknown request-body fields are handled: &#x60;Warn&#x60; (default) accepts the request and reports each one in a &#x60;Warning: 299&#x60; header and a &#x60;warnings&#x60; array; &#x60;Strict&#x60; rejects the request with 400; &#x60;Ignore&#x60; drops them silently. Any other value is rejected with 400. | [optional] 
 **idempotency_key** | **str**| 1 to 128 visible ASCII characters. Repeating a request with the same key returns the scan it created instead of queueing another | [optional] 

### Return type

[**ScanResponse**](ScanResponse.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**201** | Scan queued successfully |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**400** | Bad request; or Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;); or Request body is not valid JSON (error code &#x60;MALFORMED_JSON&#x60;) |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**403** | The API key lacks User permission |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**409** | Idempotency-Key was already used with a different scan request |  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |
**413** | Request body larger than the server&#39;s &#x60;max_body_size&#x60; (error code &#x60;PAYLOAD_TOO_LARGE&#x60;); sent with &#x60;Connection: close&#x60;, as the unread body ends the connection |  -  |
**415** | Missing &#x60;Content-Type: application/json&#x60; header (error code &#x60;UNSUPPORTED_MEDIA_TYPE&#x60;) |  -  |
**422** | Request body does not match the request schema, e.g. a missing field or wrong type (error code &#x60;INVALID_BODY&#x60;) |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**503** | Queue is full, or &#x60;webhook_url&#x60; was given and the server has no &#x60;webhook_signing_secret_file&#x60; configured; or Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  * Warning - One &#x60;299 - \&quot;unknown field \\\&quot;&lt;path&gt;\\\&quot;\&quot;&#x60; value per unknown request field (&#x60;fieldValidation&#x3D;Warn&#x60;) <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **create_stream_ticket**
> StreamTicketResponse create_stream_ticket(id)



### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.stream_ticket_response import StreamTicketResponse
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
    api_instance = cipherrun_client.ScansApi(api_client)
    id = 'id_example' # str | Scan ID

    try:
        api_response = api_instance.create_stream_ticket(id)
        print("The response of ScansApi->create_stream_ticket:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling ScansApi->create_stream_ticket: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **id** | **str**| Scan ID | 

### Return type

[**StreamTicketResponse**](StreamTicketResponse.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | One-use WebSocket ticket |  -  |
**400** | Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;) |  -  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**404** | Scan not found |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**500** | The stored scan job could not be read (error code &#x60;INTERNAL_ERROR&#x60;) |  -  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **get_scan_results**
> object get_scan_results(id)

Get scan results

Returns the complete scan results for a completed scan

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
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
    api_instance = cipherrun_client.ScansApi(api_client)
    id = 'id_example' # str | Scan ID

    try:
        # Get scan results
        api_response = api_instance.get_scan_results(id)
        print("The response of ScansApi->get_scan_results:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling ScansApi->get_scan_results: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **id** | **str**| Scan ID | 

### Return type

**object**

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | Scan results |  -  |
**400** | Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;) |  -  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**404** | Scan not found |  -  |
**409** | The scan has no results in its current state: queued or running (error code &#x60;SCAN_NOT_COMPLETED&#x60;), failed (&#x60;SCAN_FAILED&#x60;) or cancelled (&#x60;SCAN_CANCELLED&#x60;) |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**500** | The stored scan job or its results could not be read (error code &#x60;INTERNAL_ERROR&#x60;) |  -  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **get_scan_status**
> ScanStatusResponse get_scan_status(id)

Get scan status

Returns the current status and progress of a scan

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.scan_status_response import ScanStatusResponse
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
    api_instance = cipherrun_client.ScansApi(api_client)
    id = 'id_example' # str | Scan ID

    try:
        # Get scan status
        api_response = api_instance.get_scan_status(id)
        print("The response of ScansApi->get_scan_status:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling ScansApi->get_scan_status: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **id** | **str**| Scan ID | 

### Return type

[**ScanStatusResponse**](ScanStatusResponse.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | Scan status |  -  |
**400** | Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;) |  -  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**404** | Scan not found |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**500** | The stored scan job could not be read (error code &#x60;INTERNAL_ERROR&#x60;) |  -  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **websocket_handler**
> websocket_handler(id)

WebSocket endpoint for scan progress

Streams real-time progress updates for a specific scan

### Example

* Api Key Authentication (api_key):
* Api Key Authentication (stream_ticket):
* Bearer Authentication (bearer):

```python
import cipherrun_client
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

# Configure API key authorization: stream_ticket
configuration.api_key['stream_ticket'] = os.environ["API_KEY"]

# Uncomment below to setup prefix (e.g. Bearer) for API key, if needed
# configuration.api_key_prefix['stream_ticket'] = 'Bearer'

# Configure Bearer authorization: bearer
configuration = cipherrun_client.Configuration(
    access_token = os.environ["BEARER_TOKEN"]
)

# Enter a context with an instance of the API client
with cipherrun_client.ApiClient(configuration) as api_client:
    # Create an instance of the API class
    api_instance = cipherrun_client.ScansApi(api_client)
    id = 'id_example' # str | Scan ID

    try:
        # WebSocket endpoint for scan progress
        api_instance.websocket_handler(id)
    except Exception as e:
        print("Exception when calling ScansApi->websocket_handler: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **id** | **str**| Scan ID | 

### Return type

void (empty response body)

### Authorization

[api_key](../README.md#api_key), [stream_ticket](../README.md#stream_ticket), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**101** | WebSocket connection established |  -  |
**400** | Not a WebSocket upgrade request (error code &#x60;INVALID_WEBSOCKET_UPGRADE&#x60;); or Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;) |  -  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**404** | Scan not found |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**500** | The stored scan job could not be read (error code &#x60;INTERNAL_ERROR&#x60;) |  -  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

