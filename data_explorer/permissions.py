from rest_framework.permissions import BasePermission

from authentication.permissions import has_application_permission


class DataExplorerPermission(BasePermission):
    def __init__(self, permission_key):
        self.permission_key = permission_key

    def has_permission(self, request, view):
        return has_application_permission(request.user, self.permission_key)


class DataCollectionsViewPermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('data.collections.view')


class DataCollectionsManagePermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('data.collections.manage')


class DataRecordsViewPermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('data.records.view')


class DataRecordsDeletePermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('data.records.delete')


class DataIngestionExecutePermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('data.ingestion.execute')


class DataIngestionHistoryViewPermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('data.ingestion.history.view')


class SyncSchedulesViewPermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('sync.schedules.view')


class SyncSchedulesViewOrManagePermission(DataExplorerPermission):
    def __init__(self):
        super().__init__(None)

    def has_permission(self, request, view):
        return (
            has_application_permission(request.user, 'sync.schedules.view')
            or has_application_permission(request.user, 'sync.schedules.manage')
        )


class SyncSchedulesManagePermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('sync.schedules.manage')


class SyncExecutePermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('sync.execute')


class SyncPauseResumePermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('sync.pause_resume')


class IngestionJobsViewPermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('jobs.view')


class IngestionJobsRetryPermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('jobs.retry')


class IngestionJobsCancelPermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('jobs.cancel')


class RetentionManagePermission(DataExplorerPermission):
    def __init__(self):
        super().__init__('retention.manage')
