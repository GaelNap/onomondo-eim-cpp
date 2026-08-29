// Demo dataset for the standalone UI preview (see doc/webui.md).
// Captured from a live onomondo-eim instance with a simulated eSIM;
// raw data and interpretations are authentic backend output.
window.EIM_DEMO_DATA = {
 "capturedAt": 1783878494,
 "info": {
  "addInitialEimRequest": "BF577CA07A3078800365494D810E3132372E302E302E313A383030308301018401FFA55BA059301306072A8648CE3D020106082A8648CE3D03010703420004FE584A6F450459574AECA195D0299737F74C89BA2D36DF9286EC25D973037A0FBA70D14DF3E1F7D0A305E57B95B731C4DE218D2D7F9F22113ED5D18C2E3DDF1C",
  "consumerEuicc": true,
  "counterValue": 1,
  "eimCert": "-----BEGIN CERTIFICATE-----\nMIIB4jCCAYegAwIBAgIUTGB6P8Y9qfPRcs3sOh1rF5qalk4wCgYIKoZIzj0EAwIw\nRTELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUxITAfBgNVBAoMGElu\ndGVybmV0IFdpZGdpdHMgUHR5IEx0ZDAgFw0yNDA1MjIxMTEwNTVaGA8yMTI0MDQy\nODExMTA1NVowRTELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUxITAf\nBgNVBAoMGEludGVybmV0IFdpZGdpdHMgUHR5IEx0ZDBZMBMGByqGSM49AgEGCCqG\nSM49AwEHA0IABP5YSm9FBFlXSuyhldAplzf3TIm6LTbfkobsJdlzA3oPunDRTfPh\n99CjBeV7lbcxxN4hjS1/nyIRPtXRjC493xyjUzBRMB0GA1UdDgQWBBSuLb4g6A1R\n7Yj+arQrJbcEJEB9djAfBgNVHSMEGDAWgBSuLb4g6A1R7Yj+arQrJbcEJEB9djAP\nBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQDPDDvfcV0F/f+JPg0j\ntmNNXH7CY91XEAcjKMWJmYJjdwIhAIfF6YbEcAIyY5129StjAB/xtXAS4JgBHok1\no3NsXrXx\n-----END CERTIFICATE-----\n",
  "eimConfigurationData": "3078800365494D810E3132372E302E302E313A383030308301018401FFA55BA059301306072A8648CE3D020106082A8648CE3D03010703420004FE584A6F450459574AECA195D0299737F74C89BA2D36DF9286EC25D973037A0FBA70D14DF3E1F7D0A305E57B95B731C4DE218D2D7F9F22113ED5D18C2E3DDF1C",
  "eimId": "eIM",
  "esipaIp": "127.0.0.1",
  "esipaPort": 8000,
  "esipaSslCert": "Certificate:\n    Data:\n        Version: 3 (0x2)\n        Serial Number:\n            fa:ee:71:ac:9c:f8:5b:80:4d:ce:4b:d3:57:f8:32:09\n        Signature Algorithm: sha256WithRSAEncryption\n        Issuer: CN=Easy-RSA CA\n        Validity\n            Not Before: Apr 25 15:34:18 2024 GMT\n            Not After : Aug 27 15:34:18 3023 GMT\n        Subject: CN=alttest\n        Subject Public Key Info:\n            Public Key Algorithm: rsaEncryption\n                Public-Key: (2048 bit)\n                Modulus:\n                    00:94:f6:7e:2b:41:ee:00:d6:f5:2f:54:66:f4:41:\n                    39:69:ee:64:0b:15:46:59:ce:00:b6:bf:2a:aa:f7:\n                    0e:75:c4:e5:a1:b7:b3:86:1c:24:06:fa:91:41:f1:\n                    0b:87:3a:ee:26:27:28:62:1d:ac:35:54:e5:a3:ac:\n                    48:a7:9a:aa:be:2e:60:52:7c:de:cf:c3:28:11:42:\n                    57:52:9d:44:24:8f:b0:b6:fb:36:ef:4f:aa:7e:2c:\n                    57:5e:07:8a:03:fc:18:03:e8:58:6b:88:98:a8:93:\n                    ac:69:01:b1:9c:ef:3b:fe:04:47:9e:28:e2:c6:15:\n                    f9:5c:df:de:24:1e:2f:a4:e0:b2:01:94:7e:b8:00:\n                    76:b0:dd:36:55:22:f2:2d:3a:c7:b1:d8:67:7e:ca:\n                    2d:22:b8:dc:9d:87:34:0c:c1:11:c7:72:2b:b8:ed:\n                    1b:d8:75:6d:0d:49:e1:f6:bf:12:dd:19:84:87:2e:\n                    6d:c6:7d:7e:42:33:2a:05:a2:ff:5d:07:10:83:a4:\n                    c0:35:a9:f8:00:96:29:9f:bc:53:6c:81:18:7b:e4:\n                    c6:41:54:7f:12:a3:5a:77:cb:0f:cf:52:8c:83:9a:\n                    30:03:ca:77:65:b2:c0:0b:00:67:86:50:77:b1:f5:\n                    79:b7:20:62:25:f8:3b:ca:cd:c4:da:d1:c0:81:fd:\n                    db:8b\n                Exponent: 65537 (0x10001)\n        X509v3 extensions:\n            X509v3 Basic Constraints: \n                CA:FALSE\n            X509v3 Subject Key Identifier: \n                04:2E:A0:68:00:D7:DB:D3:E5:73:93:FC:1C:E5:30:78:D1:5B:24:E8\n            X509v3 Authority Key Identifier: \n                keyid:DB:4B:A9:95:2C:AD:05:9F:CF:C8:3C:DE:3B:2C:27:81:D7:28:65:48\n                DirName:/CN=Easy-RSA CA\n                serial:66:32:E7:15:AE:20:E2:D7:6B:0E:3B:A3:50:C1:25:5A:45:69:14:A0\n            X509v3 Extended Key Usage: \n                TLS Web Server Authentication\n            X509v3 Key Usage: \n                Digital Signature, Key Encipherment\n            X509v3 Subject Alternative Name: \n                DNS:localhost, IP Address:127.0.0.1\n    Signature Algorithm: sha256WithRSAEncryption\n    Signature Value:\n        41:35:5e:7e:14:46:96:3e:c9:8e:fe:88:f8:d6:07:6b:8b:b7:\n        8e:02:c4:63:97:79:ec:4a:46:cc:72:4d:7a:cc:9b:13:d9:6b:\n        5c:f9:b5:b6:c8:04:cf:f9:e0:23:b2:4e:ec:b0:80:85:84:be:\n        a9:1d:8d:4e:8b:26:09:d1:50:83:df:a2:d6:cc:ec:8c:36:b0:\n        c4:a9:cb:14:ba:2d:e2:f3:93:9a:e5:ae:fe:a6:b7:37:c2:17:\n        52:17:b2:f3:4e:3a:04:88:9b:50:7e:c5:73:6f:63:5c:ab:32:\n        47:0d:1c:b4:63:d4:de:c0:6b:ce:ec:26:8d:8c:40:83:c1:c2:\n        29:48:f8:0f:a1:b1:f9:5e:2b:91:fb:0d:32:26:db:73:ef:36:\n        03:d1:24:3e:59:8d:39:09:29:61:85:64:69:be:ee:ec:6d:dd:\n        6d:7c:93:22:b5:44:19:ed:11:f5:46:7d:f5:be:74:ce:46:85:\n        5d:24:9f:4e:b8:27:4b:7f:ba:72:5c:f7:24:10:b6:7b:fb:cb:\n        a0:d1:59:5b:d3:5f:e9:a3:e9:fd:c3:36:2f:b6:b5:eb:e6:1d:\n        9b:71:d6:53:26:95:26:64:14:25:47:b8:3b:d4:96:be:51:98:\n        e5:4d:cf:47:66:e8:fc:e9:bc:e6:6c:2b:e6:87:d8:cb:64:82:\n        d8:63:31:c9\n-----BEGIN CERTIFICATE-----\nMIIDdDCCAlygAwIBAgIRAPrucayc+FuATc5L01f4MgkwDQYJKoZIhvcNAQELBQAw\nFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwIBcNMjQwNDI1MTUzNDE4WhgPMzAyMzA4\nMjcxNTM0MThaMBIxEDAOBgNVBAMMB2FsdHRlc3QwggEiMA0GCSqGSIb3DQEBAQUA\nA4IBDwAwggEKAoIBAQCU9n4rQe4A1vUvVGb0QTlp7mQLFUZZzgC2vyqq9w51xOWh\nt7OGHCQG+pFB8QuHOu4mJyhiHaw1VOWjrEinmqq+LmBSfN7PwygRQldSnUQkj7C2\n+zbvT6p+LFdeB4oD/BgD6FhriJiok6xpAbGc7zv+BEeeKOLGFflc394kHi+k4LIB\nlH64AHaw3TZVIvItOsex2Gd+yi0iuNydhzQMwRHHciu47RvYdW0NSeH2vxLdGYSH\nLm3GfX5CMyoFov9dBxCDpMA1qfgAlimfvFNsgRh75MZBVH8So1p3yw/PUoyDmjAD\nyndlssALAGeGUHex9Xm3IGIl+DvKzcTa0cCB/duLAgMBAAGjgb4wgbswCQYDVR0T\nBAIwADAdBgNVHQ4EFgQUBC6gaADX29Plc5P8HOUweNFbJOgwUQYDVR0jBEowSIAU\n20uplSytBZ/PyDzeOywngdcoZUihGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENB\nghRmMucVriDi12sOO6NQwSVaRWkUoDATBgNVHSUEDDAKBggrBgEFBQcDATALBgNV\nHQ8EBAMCBaAwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMA0GCSqGSIb3DQEB\nCwUAA4IBAQBBNV5+FEaWPsmO/oj41gdri7eOAsRjl3nsSkbMck16zJsT2Wtc+bW2\nyATP+eAjsk7ssICFhL6pHY1OiyYJ0VCD36LWzOyMNrDEqcsUui3i85Oa5a7+prc3\nwhdSF7LzTjoEiJtQfsVzb2NcqzJHDRy0Y9TewGvO7CaNjECDwcIpSPgPobH5XiuR\n+w0yJttz7zYD0SQ+WY05CSlhhWRpvu7sbd1tfJMitUQZ7RH1Rn31vnTORoVdJJ9O\nuCdLf7pyXPckELZ7+8ug0Vlb01/po+n9wzYvtrXr5h2bcdZTJpUmZBQlR7g71Ja+\nUZjlTc9HZuj86bzmbCvmh9jLZILYYzHJ\n-----END CERTIFICATE-----\n",
  "hostname": "vm",
  "node": "onomondo_eim@vm",
  "rootCiCerts": [
   "-----BEGIN CERTIFICATE-----\nMIICSTCCAe+gAwIBAgIQbmhWeneg7nyF7hg5Y9+qejAKBggqhkjOPQQDAjBEMRgw\nFgYDVQQKEw9HU00gQXNzb2NpYXRpb24xKDAmBgNVBAMTH0dTTSBBc3NvY2lhdGlv\nbiAtIFJTUDIgUm9vdCBDSTEwIBcNMTcwMjIyMDAwMDAwWhgPMjA1MjAyMjEyMzU5\nNTlaMEQxGDAWBgNVBAoTD0dTTSBBc3NvY2lhdGlvbjEoMCYGA1UEAxMfR1NNIEFz\nc29jaWF0aW9uIC0gUlNQMiBSb290IENJMTBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABJ1qutL0HCMX52GJ6/jeibsAqZfULWj/X10p/Min6seZN+hf5llovbCNuB2n\nunLz+O8UD0SUCBUVo8e6n9X1TuajgcAwgb0wDgYDVR0PAQH/BAQDAgEGMA8GA1Ud\nEwEB/wQFMAMBAf8wEwYDVR0RBAwwCogIKwYBBAGC6WAwFwYDVR0gAQH/BA0wCzAJ\nBgdngRIBAgEAME0GA1UdHwRGMEQwQqBAoD6GPGh0dHA6Ly9nc21hLWNybC5zeW1h\ndXRoLmNvbS9vZmZsaW5lY2EvZ3NtYS1yc3AyLXJvb3QtY2kxLmNybDAdBgNVHQ4E\nFgQUgTcPUSXQsdQI1MOyMubSXnlb6/swCgYIKoZIzj0EAwIDSAAwRQIgIJdYsOMF\nWziPK7l8nh5mu0qiRiVf25oa9ullG/OIASwCIQDqCmDrYf+GziHXBOiwJwnBaeBO\naFsiLzIEOaUuZwdNUw==\n-----END CERTIFICATE-----\n",
   "-----BEGIN CERTIFICATE-----\nMIIB9zCCAZ2gAwIBAgIUSpBSCCDYPOEG/IFHUCKpZ2pIAQMwCgYIKoZIzj0EAwIw\nQzELMAkGA1UEBhMCQ0gxGTAXBgNVBAoMEE9JU1RFIEZvdW5kYXRpb24xGTAXBgNV\nBAMMEE9JU1RFIEdTTUEgQ0kgRzEwIBcNMjQwMTE2MjMxNzM5WhgPMjA1OTAxMDcy\nMzE3MzhaMEMxCzAJBgNVBAYTAkNIMRkwFwYDVQQKDBBPSVNURSBGb3VuZGF0aW9u\nMRkwFwYDVQQDDBBPSVNURSBHU01BIENJIEcxMFkwEwYHKoZIzj0CAQYIKoZIzj0D\nAQcDQgAEvZ3s3PFC4NgrCcCMmHJ6DJ66uzAHuLcvjJnOn+TtBNThS7YHLDyHCa2v\n7D+zTP+XTtgqgcLoB56Gha9EQQQ4xKNtMGswDwYDVR0TAQH/BAUwAwEB/zAQBgNV\nHREECTAHiAVghXQFDjAXBgNVHSABAf8EDTALMAkGB2eBEgECAQAwHQYDVR0OBBYE\nFEwnlnrSDBSzkelgHkHmBK1XwCIvMA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQD\nAgNIADBFAiBVcywTj017jKpAQ+gwy4MqK2hQvzve6lkvQkgSP6ykHwIhAI0KFwCD\njnPbmcJsG41hUrWNlf+IcrMvFuYii0DasBNi\n-----END CERTIFICATE-----\n",
   "-----BEGIN CERTIFICATE-----\r\nMIICUDCCAfegAwIBAgIJALh086v6bETTMAoGCCqGSM49BAMCMEQxEDAOBgNVBAMM\r\nB1Rlc3QgQ0kxETAPBgNVBAsMCFRFU1RDRVJUMRAwDgYDVQQKDAdSU1BURVNUMQsw\r\nCQYDVQQGEwJJVDAgFw0yMDA0MDEwODI3NTFaGA8yMDU1MDQwMTA4Mjc1MVowRDEQ\r\nMA4GA1UEAwwHVGVzdCBDSTERMA8GA1UECwwIVEVTVENFUlQxEDAOBgNVBAoMB1JT\r\nUFRFU1QxCzAJBgNVBAYTAklUMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAElAZX\r\npnPcKI+J1S6opHcEmSeR+cNLADbmM+LQy6lFTWXbMusXmBeZ0vJDiO4rlcEJRUbJ\r\neQHOrrqWUJGaLiDSKaOBzzCBzDAdBgNVHQ4EFgQU9UFyvfmKldZcvriKOKHBHYAK\r\nhcMwDwYDVR0TAQH/BAUwAwEB/zAXBgNVHSABAf8EDTALMAkGB2eBEgECAQAwDgYD\r\nVR0PAQH/BAQDAgEGMA4GA1UdEQQHMAWIA4g3ATBhBgNVHR8EWjBYMCqgKKAmhiRo\r\ndHRwOi8vY2kudGVzdC5leGFtcGxlLmNvbS9DUkwtQS5jcmwwKqAooCaGJGh0dHA6\r\nLy9jaS50ZXN0LmV4YW1wbGUuY29tL0NSTC1CLmNybDAKBggqhkjOPQQDAgNHADBE\r\nAiBSdWqvwgIKbOy/Ll88IIklEP8pdR0pi9OwFdlgWk/mfQIgV5goNuTSBd3S5sPB\r\ntFWTf2tuSTtgL9G2bDV0iak192s=\r\n-----END CERTIFICATE-----\r\n",
   "-----BEGIN CERTIFICATE-----\r\nMIICUTCCAfigAwIBAgIJALh086v6bETTMAoGCCqGSM49BAMCMEQxEDAOBgNVBAMM\r\nB1Rlc3QgQ0kxETAPBgNVBAsMCFRFU1RDRVJUMRAwDgYDVQQKDAdSU1BURVNUMQsw\r\nCQYDVQQGEwJJVDAgFw0yMDA0MDEwODI3NTFaGA8yMDU1MDQwMTA4Mjc1MVowRDEQ\r\nMA4GA1UEAwwHVGVzdCBDSTERMA8GA1UECwwIVEVTVENFUlQxEDAOBgNVBAoMB1JT\r\nUFRFU1QxCzAJBgNVBAYTAklUMFowFAYHKoZIzj0CAQYJKyQDAwIIAQEHA0IABCeH\r\ntNVu2CSp5r4E4Yh/a5i6/rjHY/UoN/cBE+k2Tt2+E5vAx95+Fo8eXNDBhTT8UGTm\r\nT2htxTMnyn8dzqhaKZSjgc8wgcwwHQYDVR0OBBYEFMC8cLo2kp1DtGf/V1cFMOV6\r\nuPzYMA8GA1UdEwEB/wQFMAMBAf8wFwYDVR0gAQH/BA0wCzAJBgdngRIBAgEAMA4G\r\nA1UdDwEB/wQEAwIBBjAOBgNVHREEBzAFiAOINwEwYQYDVR0fBFowWDAqoCigJoYk\r\naHR0cDovL2NpLnRlc3QuZXhhbXBsZS5jb20vQ1JMLUEuY3JsMCqgKKAmhiRodHRw\r\nOi8vY2kudGVzdC5leGFtcGxlLmNvbS9DUkwtQi5jcmwwCgYIKoZIzj0EAwIDRwAw\r\nRAIgPYrf0CKl0FBMUaHx5xS1duTDbQ4wBZN3qKBeNniuux0CIHBek2vLfoANAdtt\r\nf5u5Ce6DVC2oIfpn5UnS24F3oMqM\r\n-----END CERTIFICATE-----\r\n"
  ],
  "vsn": "0.0.2"
 },
 "devices": [
  {
   "eidValue": "89044045118427484800000000011628",
   "eimId": "eIM",
   "euicc": {
    "associationToken": 1,
    "consumerEuicc": true,
    "counterValue": 1,
    "signAlgo": "prime256v1",
    "signPubKeySet": false
   },
   "euiccType": "GSMA_SGP_22 (consumer, IoT emulation)",
   "firstSeen": 1783878494,
   "info": {},
   "label": "",
   "lastEvent": "GET EIM PACKAGE REQUEST",
   "lastSeen": 1783878494,
   "profiles": [],
   "rplmn": "",
   "secondsSinceLastSeen": 0
  },
  {
   "eidValue": "89033023931110000000076110777270",
   "eimId": "eIM",
   "euicc": {
    "associationToken": 1,
    "consumerEuicc": true,
    "counterValue": 4,
    "signAlgo": "prime256v1",
    "signPubKeySet": false
   },
   "euiccType": "GSMA_SGP_22 (consumer, IoT emulation)",
   "firstSeen": 1783878482,
   "info": {
    "cardVersion": "147.17.16",
    "euiccInfo2": "BF2238810302030182030205008303931110840C81010C8203023024830218690C0D47492D42412D55502D30343139900101B407A0050403010200",
    "freeNonVolatileMemory": 143396,
    "freeVolatileMemory": 6249,
    "imei": "359232710063670",
    "installedApplications": 12,
    "ipaFeatures": [
     "indirectRspServerCommunication"
    ],
    "ipaMode": "IPAe",
    "ipaVersion": "1.2.0",
    "profileVersion": "2.3.1",
    "sasAccreditationNumber": "GI-BA-UP-0419",
    "supportedProtocols": [
     "ipaRetrieveHttps"
    ],
    "svn": "2.5.0",
    "tac": "35923271"
   },
   "label": "FleetManager lab",
   "lastEvent": "GET EIM PACKAGE REQUEST",
   "lastSeen": 1783878483,
   "plmn": {
    "mcc": "208",
    "mnc": "01"
   },
   "profiles": [
    {
     "iccid": "893204200001144470F2",
     "profileClass": "operational",
     "profileName": "IoT EU 5MB",
     "profileState": "enabled",
     "serviceProviderName": "BICS"
    },
    {
     "iccid": "894902000021920578F7",
     "profileClass": "operational",
     "profileName": "M2M Backup",
     "profileState": "disabled",
     "serviceProviderName": "Telekom.de"
    }
   ],
   "rplmn": "02F810",
   "secondsSinceLastSeen": 11
  }
 ],
 "orders": [
  {
   "interpretation": {
    "children": [
     {
      "children": [
       {
        "children": [
         {
          "children": [
           {
            "length": 3,
            "name": "eimId",
            "tag": "80",
            "type": "UTF8String",
            "value": "eIM"
           },
           {
            "length": 1,
            "name": "counterValue",
            "tag": "81",
            "type": "INTEGER",
            "value": 2
           },
           {
            "length": 16,
            "name": "eimTransactionId",
            "tag": "82",
            "type": "TransactionId",
            "value": "F317A4908F014EA0295150DCA6E736D4"
           },
           {
            "length": 1,
            "name": "seqNumber",
            "tag": "83",
            "type": "INTEGER",
            "value": 1
           },
           {
            "children": [
             {
              "children": [
               {
                "children": [
                 {
                  "children": [
                   {
                    "length": 10,
                    "name": "iccid",
                    "tag": "5A",
                    "type": "OCTET STRING",
                    "value": "893204200001144470F2"
                   },
                   {
                    "length": 1,
                    "meaning": "enabled",
                    "name": "profileState",
                    "tag": "9F70",
                    "type": "ProfileState",
                    "value": 1
                   },
                   {
                    "length": 4,
                    "name": "serviceProviderName",
                    "tag": "91",
                    "type": "UTF8String",
                    "value": "BICS"
                   },
                   {
                    "length": 10,
                    "name": "profileName",
                    "tag": "92",
                    "type": "UTF8String",
                    "value": "IoT EU 5MB"
                   },
                   {
                    "length": 1,
                    "meaning": "operational",
                    "name": "profileClass",
                    "tag": "95",
                    "type": "ProfileClass",
                    "value": 2
                   }
                  ],
                  "length": 37,
                  "name": "ProfileInfo",
                  "tag": "E3",
                  "type": "ProfileInfo"
                 },
                 {
                  "children": [
                   {
                    "length": 10,
                    "name": "iccid",
                    "tag": "5A",
                    "type": "OCTET STRING",
                    "value": "894902000021920578F7"
                   },
                   {
                    "length": 1,
                    "meaning": "disabled",
                    "name": "profileState",
                    "tag": "9F70",
                    "type": "ProfileState",
                    "value": 0
                   },
                   {
                    "length": 10,
                    "name": "serviceProviderName",
                    "tag": "91",
                    "type": "UTF8String",
                    "value": "Telekom.de"
                   },
                   {
                    "length": 10,
                    "name": "profileName",
                    "tag": "92",
                    "type": "UTF8String",
                    "value": "M2M Backup"
                   },
                   {
                    "length": 1,
                    "meaning": "operational",
                    "name": "profileClass",
                    "tag": "95",
                    "type": "ProfileClass",
                    "value": 2
                   }
                  ],
                  "length": 43,
                  "name": "ProfileInfo",
                  "tag": "E3",
                  "type": "ProfileInfo"
                 }
                ],
                "length": 84,
                "name": "profileInfoListOk",
                "tag": "A0",
                "type": "SEQUENCE OF ProfileInfo"
               }
              ],
              "length": 86,
              "name": "listProfileInfoResult",
              "tag": "BF2D",
              "type": "ProfileInfoListResponse"
             }
            ],
            "length": 89,
            "name": "euiccResult",
            "tag": "30",
            "type": "SEQUENCE OF EuiccResultData"
           }
          ],
          "length": 120,
          "name": "euiccPackageResultDataSigned",
          "tag": "30",
          "type": "EuiccPackageResultDataSigned"
         },
         {
          "length": 1,
          "name": "euiccSignEPR",
          "tag": "5F37",
          "type": "OCTET STRING",
          "value": "00"
         }
        ],
        "length": 126,
        "name": "euiccPackageResultSigned",
        "tag": "A0",
        "type": "EuiccPackageResultSigned"
       }
      ],
      "length": 128,
      "name": "euiccPackageResult",
      "tag": "BF51",
      "type": "EuiccPackageResult"
     }
    ],
    "length": 132,
    "name": "provideEimPackageResult",
    "tag": "BF50",
    "type": "ProvideEimPackageResult"
   },
   "outcome": [
    {
     "listProfileInfoResult": {
      "finalResult": "successResult",
      "profileInfoList": [
       {
        "iccid": "893204200001144470F2",
        "profileClass": "operational",
        "profileName": "IoT EU 5MB",
        "profileState": "enabled",
        "serviceProviderName": "BICS"
       },
       {
        "iccid": "894902000021920578F7",
        "profileClass": "operational",
        "profileName": "M2M Backup",
        "profileState": "disabled",
        "serviceProviderName": "Telekom.de"
       }
      ]
     }
    }
   ],
   "rawData": "BF508184BF518180A07E3078800365494D8101028210F317A4908F014EA0295150DCA6E736D48301013059BF2D56A054E3255A0A893204200001144470F29F700101910442494353920A496F5420455520354D42950102E32B5A0A894902000021920578F79F700100910A54656C656B6F6D2E6465920A4D324D204261636B75709501025F370100",
   "resource": {
    "eidValue": "89033023931110000000076110777270",
    "order": {
     "psmo": [
      {
       "listProfileInfo": {
        "tagList": "5A9F70919295"
       }
      }
     ]
    }
   },
   "status": "done",
   "timestamp": "1783878482",
   "facility": "psmo",
   "resourceId": "f7b9c651-cacd-4c54-afb6-2b80ae31927c"
  },
  {
   "interpretation": {
    "children": [
     {
      "children": [
       {
        "children": [
         {
          "children": [
           {
            "length": 3,
            "name": "eimId",
            "tag": "80",
            "type": "UTF8String",
            "value": "eIM"
           },
           {
            "length": 1,
            "name": "counterValue",
            "tag": "81",
            "type": "INTEGER",
            "value": 3
           },
           {
            "length": 16,
            "name": "eimTransactionId",
            "tag": "82",
            "type": "TransactionId",
            "value": "835FB6754ABC8AA19B1894D5E20A0D93"
           },
           {
            "length": 1,
            "name": "seqNumber",
            "tag": "83",
            "type": "INTEGER",
            "value": 1
           },
           {
            "children": [
             {
              "length": 1,
              "meaning": "ok",
              "name": "enableResult",
              "tag": "83",
              "type": "EnableProfileResult",
              "value": 0
             },
             {
              "children": [
               {
                "children": [
                 {
                  "children": [
                   {
                    "length": 10,
                    "name": "iccid",
                    "tag": "5A",
                    "type": "OCTET STRING",
                    "value": "893204200001144470F2"
                   },
                   {
                    "length": 1,
                    "meaning": "enabled",
                    "name": "profileState",
                    "tag": "9F70",
                    "type": "ProfileState",
                    "value": 1
                   },
                   {
                    "length": 4,
                    "name": "serviceProviderName",
                    "tag": "91",
                    "type": "UTF8String",
                    "value": "BICS"
                   },
                   {
                    "length": 10,
                    "name": "profileName",
                    "tag": "92",
                    "type": "UTF8String",
                    "value": "IoT EU 5MB"
                   },
                   {
                    "length": 1,
                    "meaning": "operational",
                    "name": "profileClass",
                    "tag": "95",
                    "type": "ProfileClass",
                    "value": 2
                   }
                  ],
                  "length": 37,
                  "name": "ProfileInfo",
                  "tag": "E3",
                  "type": "ProfileInfo"
                 },
                 {
                  "children": [
                   {
                    "length": 10,
                    "name": "iccid",
                    "tag": "5A",
                    "type": "OCTET STRING",
                    "value": "894902000021920578F7"
                   },
                   {
                    "length": 1,
                    "meaning": "disabled",
                    "name": "profileState",
                    "tag": "9F70",
                    "type": "ProfileState",
                    "value": 0
                   },
                   {
                    "length": 10,
                    "name": "serviceProviderName",
                    "tag": "91",
                    "type": "UTF8String",
                    "value": "Telekom.de"
                   },
                   {
                    "length": 10,
                    "name": "profileName",
                    "tag": "92",
                    "type": "UTF8String",
                    "value": "M2M Backup"
                   },
                   {
                    "length": 1,
                    "meaning": "operational",
                    "name": "profileClass",
                    "tag": "95",
                    "type": "ProfileClass",
                    "value": 2
                   }
                  ],
                  "length": 43,
                  "name": "ProfileInfo",
                  "tag": "E3",
                  "type": "ProfileInfo"
                 }
                ],
                "length": 84,
                "name": "profileInfoListOk",
                "tag": "A0",
                "type": "SEQUENCE OF ProfileInfo"
               }
              ],
              "length": 86,
              "name": "listProfileInfoResult",
              "tag": "BF2D",
              "type": "ProfileInfoListResponse"
             }
            ],
            "length": 92,
            "name": "euiccResult",
            "tag": "30",
            "type": "SEQUENCE OF EuiccResultData"
           }
          ],
          "length": 123,
          "name": "euiccPackageResultDataSigned",
          "tag": "30",
          "type": "EuiccPackageResultDataSigned"
         },
         {
          "length": 1,
          "name": "euiccSignEPR",
          "tag": "5F37",
          "type": "OCTET STRING",
          "value": "00"
         }
        ],
        "length": 129,
        "name": "euiccPackageResultSigned",
        "tag": "A0",
        "type": "EuiccPackageResultSigned"
       }
      ],
      "length": 132,
      "name": "euiccPackageResult",
      "tag": "BF51",
      "type": "EuiccPackageResult"
     }
    ],
    "length": 136,
    "name": "provideEimPackageResult",
    "tag": "BF50",
    "type": "ProvideEimPackageResult"
   },
   "outcome": [
    {
     "enableResult": "ok"
    },
    {
     "listProfileInfoResult": {
      "finalResult": "successResult",
      "profileInfoList": [
       {
        "iccid": "893204200001144470F2",
        "profileClass": "operational",
        "profileName": "IoT EU 5MB",
        "profileState": "enabled",
        "serviceProviderName": "BICS"
       },
       {
        "iccid": "894902000021920578F7",
        "profileClass": "operational",
        "profileName": "M2M Backup",
        "profileState": "disabled",
        "serviceProviderName": "Telekom.de"
       }
      ]
     }
    }
   ],
   "rawData": "BF508188BF518184A08181307B800365494D8101038210835FB6754ABC8AA19B1894D5E20A0D93830101305C830100BF2D56A054E3255A0A893204200001144470F29F700101910442494353920A496F5420455520354D42950102E32B5A0A894902000021920578F79F700100910A54656C656B6F6D2E6465920A4D324D204261636B75709501025F370100",
   "resource": {
    "eidValue": "89033023931110000000076110777270",
    "order": {
     "psmo": [
      {
       "enable": {
        "iccid": "893204200001144470F2",
        "rollback": false
       }
      },
      {
       "listProfileInfo": {
        "tagList": "5A9F70919295"
       }
      }
     ]
    }
   },
   "status": "done",
   "timestamp": "1783878483",
   "facility": "psmo",
   "resourceId": "7020d45f-d44b-4a82-9acf-fc273d9a1db2"
  },
  {
   "interpretation": null,
   "outcome": [],
   "rawData": null,
   "resource": {
    "eidValue": "89033023931110000000076110777270",
    "order": {
     "psmo": [
      {
       "disable": {
        "iccid": "894902000021920578F7"
       }
      }
     ]
    }
   },
   "status": "new",
   "timestamp": "1783878494",
   "facility": "psmo",
   "resourceId": "89ebb4da-d833-41e4-bcfa-08366071fe07"
  },
  {
   "interpretation": null,
   "outcome": [],
   "rawData": null,
   "resource": {
    "eidValue": "89044045118427484800000000011628",
    "order": {
     "psmo": [
      {
       "listProfileInfo": {
        "tagList": "5A9F70919295"
       }
      }
     ]
    }
   },
   "status": "new",
   "timestamp": "1783878494",
   "facility": "psmo",
   "resourceId": "4eca8509-cadf-4647-9670-0cbea3c31e20"
  },
  {
   "interpretation": {
    "children": [
     {
      "children": [
       {
        "children": [
         {
          "children": [
           {
            "length": 3,
            "name": "eimId",
            "tag": "80",
            "type": "UTF8String",
            "value": "eIM"
           },
           {
            "length": 1,
            "name": "counterValue",
            "tag": "81",
            "type": "INTEGER",
            "value": 4
           },
           {
            "length": 16,
            "name": "eimTransactionId",
            "tag": "82",
            "type": "TransactionId",
            "value": "8ABBA978BE55C7ECF404B44B692C596D"
           },
           {
            "length": 1,
            "name": "seqNumber",
            "tag": "83",
            "type": "INTEGER",
            "value": 1
           },
           {
            "children": [
             {
              "children": [
               {
                "children": [
                 {
                  "children": [
                   {
                    "length": 3,
                    "name": "eimId",
                    "tag": "80",
                    "type": "UTF8String",
                    "value": "eIM"
                   }
                  ],
                  "length": 5,
                  "name": "EimIdInfo",
                  "tag": "30",
                  "type": "EimIdInfo"
                 }
                ],
                "length": 7,
                "name": "eimIdList",
                "tag": "A0",
                "type": "SEQUENCE OF EimIdInfo"
               }
              ],
              "length": 9,
              "name": "listEimResult",
              "tag": "AB",
              "type": "ListEimResult"
             }
            ],
            "length": 11,
            "name": "euiccResult",
            "tag": "30",
            "type": "SEQUENCE OF EuiccResultData"
           }
          ],
          "length": 42,
          "name": "euiccPackageResultDataSigned",
          "tag": "30",
          "type": "EuiccPackageResultDataSigned"
         },
         {
          "length": 1,
          "name": "euiccSignEPR",
          "tag": "5F37",
          "type": "OCTET STRING",
          "value": "00"
         }
        ],
        "length": 48,
        "name": "euiccPackageResultSigned",
        "tag": "A0",
        "type": "EuiccPackageResultSigned"
       }
      ],
      "length": 50,
      "name": "euiccPackageResult",
      "tag": "BF51",
      "type": "EuiccPackageResult"
     }
    ],
    "length": 53,
    "name": "provideEimPackageResult",
    "tag": "BF50",
    "type": "ProvideEimPackageResult"
   },
   "outcome": [
    {
     "listEimResult": {
      "eimIdList": [
       {
        "eimId": "eIM"
       }
      ],
      "finalResult": "successResult"
     }
    }
   ],
   "rawData": "BF5035BF5132A030302A800365494D81010482108ABBA978BE55C7ECF404B44B692C596D830101300BAB09A0073005800365494D5F370100",
   "resource": {
    "eidValue": "89033023931110000000076110777270",
    "order": {
     "eco": [
      {
       "listEim": {}
      }
     ]
    }
   },
   "status": "done",
   "timestamp": "1783878483",
   "facility": "eco",
   "resourceId": "19321ba2-a5da-4f7d-a62d-c0297a5762a9"
  },
  {
   "interpretation": {
    "children": [
     {
      "children": [
       {
        "children": [
         {
          "length": 16,
          "name": "transactionId",
          "tag": "80",
          "type": "TransactionId",
          "value": "C5F0DDFF99E14CE3B2BC820A940CE405"
         },
         {
          "children": [
           {
            "length": 1,
            "name": "seqNumber",
            "tag": "80",
            "type": "INTEGER",
            "value": 1
           },
           {
            "length": 2,
            "meaning": "notificationLocalDisable",
            "name": "profileManagementOperation",
            "tag": "81",
            "type": "NotificationEvent",
            "value": "0520"
           },
           {
            "length": 14,
            "name": "notificationAddress",
            "tag": "0C",
            "type": "UTF8String",
            "value": "127.0.0.1:9700"
           },
           {
            "length": 10,
            "name": "iccid",
            "tag": "5A",
            "type": "OCTET STRING",
            "value": "893204200001144470F2"
           }
          ],
          "length": 35,
          "name": "notificationMetadata",
          "tag": "BF2F",
          "type": "NotificationMetadata"
         },
         {
          "length": 7,
          "name": "smdpOid",
          "tag": "06",
          "type": "OBJECT IDENTIFIER",
          "value": "1.2.840.114283.1"
         },
         {
          "children": [
           {
            "children": [
             {
              "length": 16,
              "name": "aid",
              "tag": "4F",
              "type": "OCTET STRING",
              "value": "A0000005591010FFFFFFFF8900001100"
             },
             {
              "length": 9,
              "name": "simaResponse",
              "tag": "04",
              "type": "OCTET STRING",
              "value": "3007A0053003800100"
             }
            ],
            "length": 29,
            "name": "successResult",
            "tag": "A0",
            "type": "SuccessResult"
           }
          ],
          "length": 31,
          "name": "finalResult",
          "tag": "A2",
          "type": "FinalResult"
         }
        ],
        "length": 98,
        "name": "profileInstallationResultData",
        "tag": "BF27",
        "type": "ProfileInstallationResultData"
       },
       {
        "length": 1,
        "name": "euiccSignPIR",
        "tag": "5F37",
        "type": "OCTET STRING",
        "value": "00"
       }
      ],
      "length": 105,
      "name": "profileInstallationResult",
      "tag": "BF37",
      "type": "ProfileInstallationResult"
     }
    ],
    "length": 108,
    "name": "handleNotificationEsipa",
    "tag": "BF3D",
    "type": "HandleNotificationEsipa"
   },
   "outcome": [
    {
     "profileInstallationResult": {
      "finalResult": "successResult",
      "iccid": "893204200001144470F2"
     }
    }
   ],
   "rawData": "BF3D6CBF3769BF27628010C5F0DDFF99E14CE3B2BC820A940CE405BF2F23800101810205200C0E3132372E302E302E313A393730305A0A893204200001144470F206072A864886FC6B01A21FA01D4F10A0000005591010FFFFFFFF890000110004093007A00530038001005F370100",
   "resource": {
    "eidValue": "89033023931110000000076110777270",
    "order": {
     "download": {
      "activationCode": "1$smdpp.test.rsp.sysmocom.de$TS48V1-A-UNIQUE",
      "downloadModeHint": "direct"
     }
    }
   },
   "status": "done",
   "timestamp": "1783878483",
   "facility": "download",
   "resourceId": "ef83a578-9f35-4c0f-9592-7ed517e469d8"
  },
  {
   "interpretation": {
    "children": [
     {
      "children": [
       {
        "children": [
         {
          "children": [
           {
            "length": 3,
            "name": "unknown",
            "tag": "81",
            "value": "020301"
           },
           {
            "length": 3,
            "name": "unknown",
            "tag": "82",
            "value": "020500"
           },
           {
            "length": 3,
            "name": "unknown",
            "tag": "83",
            "value": "931110"
           },
           {
            "length": 12,
            "name": "unknown",
            "tag": "84",
            "value": "81010C820302302483021869"
           },
           {
            "length": 13,
            "name": "unknown",
            "tag": "0C",
            "value": "47492D42412D55502D30343139"
           },
           {
            "length": 1,
            "name": "unknown",
            "tag": "90",
            "value": "01"
           },
           {
            "children": [
             {
              "children": [
               {
                "length": 3,
                "name": "unknown",
                "tag": "04",
                "value": "010200"
               }
              ],
              "length": 5,
              "name": "unknown",
              "tag": "A0"
             }
            ],
            "length": 7,
            "name": "unknown",
            "tag": "B4"
           }
          ],
          "length": 56,
          "name": "euiccInfo2",
          "tag": "BF22",
          "type": "ANY"
         },
         {
          "children": [
           {
            "length": 2,
            "meaning": "indirectRspServerCommunication",
            "name": "ipaFeatures",
            "tag": "80",
            "type": "IpaFeatures",
            "value": "0040"
           },
           {
            "length": 2,
            "meaning": "ipaRetrieveHttps",
            "name": "ipaSupportedProtocols",
            "tag": "81",
            "type": "IpaSupportedProtocols",
            "value": "0080"
           }
          ],
          "length": 8,
          "name": "ipaCapabilities",
          "tag": "A8",
          "type": "IpaCapabilities"
         },
         {
          "children": [
           {
            "length": 4,
            "name": "unknown",
            "tag": "80",
            "value": "35923271"
           },
           {
            "length": 8,
            "name": "unknown",
            "tag": "82",
            "value": "53292317003676F0"
           }
          ],
          "length": 16,
          "name": "deviceInfo",
          "tag": "A9",
          "type": "ANY"
         }
        ],
        "length": 87,
        "name": "ipaEuiccData",
        "tag": "A0",
        "type": "IpaEuiccData"
       }
      ],
      "length": 89,
      "name": "ipaEuiccDataResponse",
      "tag": "BF52",
      "type": "IpaEuiccDataResponse"
     }
    ],
    "length": 92,
    "name": "provideEimPackageResult",
    "tag": "BF50",
    "type": "ProvideEimPackageResult"
   },
   "outcome": [
    {
     "euiccDataResult": {
      "edrResult": "ok",
      "euiccData": {
       "deviceInfo": "3010800435923271820853292317003676F0",
       "euiccInfo2": "BF2238810302030182030205008303931110840C81010C8203023024830218690C0D47492D42412D55502D30343139900101B407A0050403010200",
       "ipaCapabilities": "30088002004081020080"
      }
     }
    }
   ],
   "rawData": "BF505CBF5259A057BF2238810302030182030205008303931110840C81010C8203023024830218690C0D47492D42412D55502D30343139900101B407A0050403010200A8088002004081020080A910800435923271820853292317003676F0",
   "resource": {
    "eidValue": "89033023931110000000076110777270",
    "order": {
     "edr": {
      "tagList": "BF2288A9A5A6"
     }
    }
   },
   "status": "done",
   "timestamp": "1783878482",
   "facility": "edr",
   "resourceId": "da281a70-5fc1-4344-9ba0-724dde6ae8fa"
  },
  {
   "interpretation": null,
   "outcome": [],
   "rawData": null,
   "resource": {
    "eidValue": "89044045118427484800000000011628",
    "order": {
     "edr": {
      "tagList": "BF2288A9A5A6"
     }
    }
   },
   "status": "work",
   "timestamp": "1783878494",
   "facility": "edr",
   "resourceId": "77f7000f-1228-40cb-9dca-a5c3569fe573"
  },
  {
   "interpretation": null,
   "outcome": [
    {
     "appletParameters": {
      "associationToken": 1,
      "consumerEuicc": true,
      "counterValue": 4,
      "signAlgo": "prime256v1",
      "signPubKey": ""
     }
    }
   ],
   "rawData": null,
   "resource": {
    "eidValue": "89033023931110000000076110777270",
    "order": {
     "euicc": [
      {
       "read": true
      }
     ]
    }
   },
   "status": "done",
   "timestamp": "1783878492",
   "facility": "euicc",
   "resourceId": "655963d3-49c7-4b25-b136-6282a416dd19"
  }
 ]
};
