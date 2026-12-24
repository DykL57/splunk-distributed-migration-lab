# lab_ta_pfsense

Splunk add-on for pfSense firewall logs (filterlog) sent over syslog in RFC 5424 format.
It parses the events, extracts the fields and maps them to the CIM Network Traffic data model.

## Where to install

Install the same package on every tier. Each tier uses only its own part.

| Tier | What it uses | How to load it |
|---|---|---|
| Indexer or HF (first full instance that parses the data) | Timestamp, line breaking, sourcetype split | Restart |
| Search Head | Field extraction, CIM mapping, eventtype, tags | `/en-US/debug/refresh` |

The add-on contains no inputs and no index. Set the network input to `sourcetype = pfsense:firewall`.
The CIM app (`Splunk_SA_CIM`) is required on the Search Head for the data model.

## Sourcetypes

| Sourcetype | Content |
|---|---|
| `pfsense:firewall` | filterlog events, mapped to CIM |
| `pfsense:dhcpd` | DHCP server events, no field extraction |
| `pfsense:system` | All other pfSense programs, no field extraction |

## CIM mapping

| CIM field | Source |
|---|---|
| `action` | pass = allowed, block = blocked (original value in `vendor_action`) |
| `direction` | in = inbound, out = outbound, relative to the firewall interface |
| `src`, `dest`, `src_port`, `dest_port` | Extracted from the event |
| `src_interface`, `dest_interface` | `iface`, by direction |
| `rule` | `tracker`, the pfSense rule tracking ID |
| `transport` | Lower-case protocol; ICMPv6 = icmp, Options = hopopt |
| `dvc` | `host` |
| `vendor_product` | Netgate pfSense |

## Known limits

- `protocol` holds the transport protocol (tcp, udp), not the layer 3 value CIM describes. Existing detections filter on it.
- `transport` can be `igmp` or `hopopt`, which are outside the values CIM lists (icmp, tcp, udp).
- `bytes` is not filled. pfSense logs the length of one packet, not the volume of a connection.
- The timestamp settings expect the header Splunk adds to UDP syslog, followed by the RFC 5424 header.
