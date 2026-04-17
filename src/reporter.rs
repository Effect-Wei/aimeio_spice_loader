pub trait Reporter {
    fn info(&mut self, message: &str);
    fn debug(&mut self, message: &str);
    fn error(&mut self, message: &str);
}

pub struct ConsoleReporter {
    debug_enabled: bool,
}

impl ConsoleReporter {
    pub fn new(debug_enabled: bool) -> Self {
        Self { debug_enabled }
    }
}

impl Reporter for ConsoleReporter {
    fn info(&mut self, message: &str) {
        println!("{message}");
    }

    fn debug(&mut self, message: &str) {
        if self.debug_enabled {
            println!("{message}");
        }
    }

    fn error(&mut self, message: &str) {
        eprintln!("{message}");
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct RecordingReporter {
    pub info_messages: Vec<String>,
    pub debug_messages: Vec<String>,
    pub error_messages: Vec<String>,
}

#[cfg(test)]
impl Reporter for RecordingReporter {
    fn info(&mut self, message: &str) {
        self.info_messages.push(message.to_string());
    }

    fn debug(&mut self, message: &str) {
        self.debug_messages.push(message.to_string());
    }

    fn error(&mut self, message: &str) {
        self.error_messages.push(message.to_string());
    }
}
