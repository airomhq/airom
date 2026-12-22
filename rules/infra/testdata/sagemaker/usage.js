// airom: sagemaker/endpoint-name
await client.send(new InvokeEndpointCommand({ EndpointName: "ranker-prod", Body: body }));

const ENDPOINT = "scorer-prod";
// airom: sagemaker/endpoint-name-variable
await client.send(new InvokeEndpointCommand({ EndpointName: ENDPOINT, Body: body }));
