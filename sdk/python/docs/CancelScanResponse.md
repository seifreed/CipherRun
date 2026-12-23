# CancelScanResponse

Answer to a successful `DELETE /api/v1/scan/{id}`

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**message** | **str** | Confirmation message | 
**scan_id** | **str** | ID of the cancelled scan | 

## Example

```python
from cipherrun_client.models.cancel_scan_response import CancelScanResponse

# TODO update the JSON string below
json = "{}"
# create an instance of CancelScanResponse from a JSON string
cancel_scan_response_instance = CancelScanResponse.from_json(json)
# print the JSON string representation of the object
print(CancelScanResponse.to_json())

# convert the object into a dict
cancel_scan_response_dict = cancel_scan_response_instance.to_dict()
# create an instance of CancelScanResponse from a dict
cancel_scan_response_from_dict = CancelScanResponse.from_dict(cancel_scan_response_dict)
```
[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


