//! Reads one public page, with macOS's own web client.
use block2::RcBlock;
use objc2::rc::autoreleasepool;
use objc2::runtime::AnyObject;
use objc2_foundation::{
    NSData, NSDictionary, NSError, NSHTTPURLResponse, NSString, NSURL, NSURLResponse, NSURLSession,
    NSURLSessionConfiguration, ns_string,
};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// How often Ronde looks how much has come.
const LOOK: Duration = Duration::from_millis(100);

/// Without cookies nor memory, and never over a phone's connection, which costs its owner.
pub fn download(address: &str, limit: usize, time: Duration) -> Result<Vec<u8>, String> {
    let (sender, answer) = channel();
    let received = RcBlock::new(move |data: *mut NSData, response: *mut NSURLResponse, error: *mut NSError| {
        // SAFETY: macOS gives either null or an object that lives as long as this call.
        let (data, response, error) = unsafe { (data.as_ref(), response.as_ref(), error.as_ref()) };
        let code =
            response.and_then(|response| response.downcast_ref::<NSHTTPURLResponse>()).map(|page| page.statusCode());
        let result = match (data, code, error) {
            (_, _, Some(error)) => Err(error.localizedDescription().to_string()),
            (Some(data), Some(200), None) => Ok(data.to_vec()),
            (_, code, None) => Err(format!("the site answered {}", code.unwrap_or_default())),
        };
        // Nobody listens any more after the time limit.
        let _ = sender.send(result);
    });
    autoreleasepool(|_| {
        let address = NSURL::URLWithString(&NSString::from_str(address)).ok_or("not an address")?;
        let choices = NSURLSessionConfiguration::ephemeralSessionConfiguration();
        choices.setAllowsExpensiveNetworkAccess(false);
        choices.setAllowsConstrainedNetworkAccess(false);
        choices.setHTTPCookieStorage(None);
        // Otherwise macOS adds its own version and Ronde's, which nobody needs to know.
        let headers = NSDictionary::from_slices(&[ns_string!("User-Agent")], &[ns_string!("Ronde") as &AnyObject]);
        // SAFETY: both the name and the value are texts, as macOS expects.
        unsafe { choices.setHTTPAdditionalHeaders(Some(headers.cast_unchecked())) };
        choices.setTimeoutIntervalForResource(time.as_secs_f64());
        let session = NSURLSession::sessionWithConfiguration(&choices);
        // SAFETY: the block only touches what macOS gives it, and a channel made to be used from any thread.
        let task = unsafe { session.dataTaskWithURL_completionHandler(&address, &received) };
        task.resume();
        let end = Instant::now() + time;
        let result = loop {
            match answer.recv_timeout(LOOK) {
                Ok(result) => break result,
                Err(RecvTimeoutError::Disconnected) => break Err("no answer".to_owned()),
                Err(RecvTimeoutError::Timeout) if Instant::now() > end => break Err("no answer in time".to_owned()),
                Err(RecvTimeoutError::Timeout) => {
                    if usize::try_from(task.countOfBytesReceived()).is_ok_and(|size| size > limit) {
                        break Err("the page is too large".to_owned());
                    }
                }
            }
        };
        session.invalidateAndCancel();
        result.and_then(|page| if page.len() > limit { Err("the page is too large".to_owned()) } else { Ok(page) })
    })
}
