package main

import "time"

const largeMessageBytes = 1 << 20

// A largeMessages bounds the large messages that the server holds in memory across its listeners.
// held has a value for each of them, and one more waits up to wait for one of them to end.
type largeMessages struct {
	held chan struct{}
	wait time.Duration
}

func newLargeMessages(largeMessageCount int) *largeMessages {
	return &largeMessages{held: make(chan struct{}, largeMessageCount), wait: 30 * time.Second}
}

// A largeCount is one connection's part of the bound: counted holds while its message or command in
// progress is large.
type largeCount struct {
	bound   *largeMessages
	counted bool
}

// begin counts the message or command in progress as large, once, and returns false where the bound
// stays reached for the whole wait.
func (count *largeCount) begin() bool {
	if !count.counted {
		select {
		case count.bound.held <- struct{}{}:
			count.counted = true
		case <-time.After(count.bound.wait):
		}
	}
	return count.counted
}

func (count *largeCount) end() {
	if count.counted {
		<-count.bound.held
		count.counted = false
	}
}
