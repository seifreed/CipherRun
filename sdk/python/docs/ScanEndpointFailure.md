# ScanEndpointFailure

An address or MX host a scan could not scan

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**endpoint** | **str** | The address (&#x60;192.0.2.1&#x60;), MX host (&#x60;mx.example.net&#x60;) or MX host address (&#x60;mx.example.net (192.0.2.1)&#x60;) | 
**error** | **str** | Why it could not be scanned | 

## Example

```python
from cipherrun_client.models.scan_endpoint_failure import ScanEndpointFailure

# TODO update the JSON string below
json = "{}"
# create an instance of ScanEndpointFailure from a JSON string
scan_endpoint_failure_instance = ScanEndpointFailure.from_json(json)
# print the JSON string representation of the object
print(ScanEndpointFailure.to_json())

# convert the object into a dict
scan_endpoint_failure_dict = scan_endpoint_failure_instance.to_dict()
# create an instance of ScanEndpointFailure from a dict
scan_endpoint_failure_from_dict = ScanEndpointFailure.from_dict(scan_endpoint_failure_dict)
```
[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


