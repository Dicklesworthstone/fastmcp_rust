//! Translate a validated peer cancellation into a DPoP terminal outcome.
//! The core decoder owns both IDs, acknowledgement, quotas and terminal state.

use fastmcp_protocol::{CoreResult, ServerNotification};

use super::super::{DpopStreamError, StreamDecoder, StreamEvent};
use crate::http_auth::rpc::ManagedCoreEvent;
use crate::http_auth::rpc::subscription::SubscriptionDecoder;

impl StreamDecoder for SubscriptionDecoder {
    type Terminal = Result<CoreResult, DpopStreamError>;

    fn completes_on_terminal(&self) -> bool {
        true
    }

    fn admit(
        &mut self,
        frame: &[u8],
        allow_notification: bool,
    ) -> Result<StreamEvent<Self::Terminal>, DpopStreamError> {
        if !allow_notification {
            return Err(self.json_error(frame).into());
        }
        match SubscriptionDecoder::admit(self, frame)? {
            ManagedCoreEvent::Notification(notification)
                if matches!(notification.as_ref(), ServerNotification::Cancelled(_)) =>
            {
                Ok(StreamEvent::Result(Err(
                    DpopStreamError::SubscriptionCancelled,
                )))
            }
            ManagedCoreEvent::Notification(notification) => {
                Ok(StreamEvent::Notification(notification))
            }
            ManagedCoreEvent::Result(result) => Ok(StreamEvent::Result(Ok(*result))),
        }
    }

    fn usage(&self) -> (usize, usize) {
        SubscriptionDecoder::usage(self)
    }
}
