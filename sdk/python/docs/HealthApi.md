# cipherrun_client.HealthApi

All URIs are relative to *http://localhost:8080*

Method | HTTP request | Description
------------- | ------------- | -------------
[**health_check**](HealthApi.md#health_check) | **GET** /api/v1/health | Health check endpoint


# **health_check**
> HealthResponse health_check()

Health check endpoint

Returns the health status of the API service. The endpoint is unauthenticated, so like Kubernetes `/livez` and `/readyz` it reports only whether the service and its backends work: the process-wide scan counts are on the administrator-only `/api/v1/metrics`.

### Example


```python
import cipherrun_client
from cipherrun_client.models.health_response import HealthResponse
from cipherrun_client.rest import ApiException
from pprint import pprint

# Defining the host is optional and defaults to http://localhost:8080
# See configuration.py for a list of all supported configuration parameters.
configuration = cipherrun_client.Configuration(
    host = "http://localhost:8080"
)


# Enter a context with an instance of the API client
with cipherrun_client.ApiClient(configuration) as api_client:
    # Create an instance of the API class
    api_instance = cipherrun_client.HealthApi(api_client)

    try:
        # Health check endpoint
        api_response = api_instance.health_check()
        print("The response of HealthApi->health_check:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling HealthApi->health_check: %s\n" % e)
```



### Parameters

This endpoint does not need any parameter.

### Return type

[**HealthResponse**](HealthResponse.md)

### Authorization

No authorization required

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | Service health status |  -  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

