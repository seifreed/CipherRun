# ScanStatusResponse

Scan status response

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**completed_at** | **datetime** | When scan completed | [optional] 
**current_stage** | **str** | Current stage being executed | [optional] 
**error** | **str** | Error message if failed | [optional] 
**eta_seconds** | **int** | Estimated seconds until completion of a running scan, counted down from the last progress update; absent when there is no estimate yet or the estimate has passed | [optional] 
**failed_endpoints** | [**List[ScanEndpointFailure]**](ScanEndpointFailure.md) | The addresses of a multi-IP scan, and the MX hosts or MX addresses of a &#x60;--mx&#x60; scan, that a completed scan could not scan | [optional] 
**failed_phases** | [**List[ScanPhaseFailure]**](ScanPhaseFailure.md) | The phases of a completed scan that could not complete | [optional] 
**incomplete** | **bool** | Whether a completed scan&#39;s results leave part of the scan out: a phase that could not complete, or an address or MX host that could not be scanned (&#x60;failed_phases&#x60;, &#x60;failed_endpoints&#x60;). The scan still ran, so its status stays &#x60;completed&#x60;; the CLI exits 1 for the same scan. Absent while the scan is not completed | [optional] 
**progress** | **int** | Progress percentage (0-100) | 
**results_url** | **str** | Link to results (if completed) | [optional] 
**retry_at** | **datetime** | Earliest time the next attempt of a queued scan may start, while it waits out the backoff after a failed attempt (&#x60;error&#x60; holds that attempt&#39;s failure); absent otherwise | [optional] 
**scan_id** | **str** | Unique scan ID | 
**started_at** | **datetime** | When scan started | [optional] 
**status** | [**ScanStatus**](ScanStatus.md) | Current status | 

## Example

```python
from cipherrun_client.models.scan_status_response import ScanStatusResponse

# TODO update the JSON string below
json = "{}"
# create an instance of ScanStatusResponse from a JSON string
scan_status_response_instance = ScanStatusResponse.from_json(json)
# print the JSON string representation of the object
print(ScanStatusResponse.to_json())

# convert the object into a dict
scan_status_response_dict = scan_status_response_instance.to_dict()
# create an instance of ScanStatusResponse from a dict
scan_status_response_from_dict = ScanStatusResponse.from_dict(scan_status_response_dict)
```
[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


