from .http_client import ApplicationHTTPClient


class ApplicationAPIService:
    def __init__(self, application, client=None, **client_options):
        self.application = application
        self.client = client or ApplicationHTTPClient(application, **client_options)

    def request(self, method, documented_endpoint, **kwargs):
        return self.client.request(method, documented_endpoint, **kwargs)


def service_for(application, **client_options):
    return ApplicationAPIService(application, **client_options)
