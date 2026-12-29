package trafficgen

// TxBackend transmits pre-built Ethernet frames. SendBatch sends as many of
// frames as the underlying ring/socket will accept right now and returns the
// count actually sent (0 = backpressure; the caller retries the tail). It must
// finish with the frames before returning — the caller reuses the buffers.
//
// A non-nil error means the backend is PERMANENTLY unable to send (its socket
// is closed), not that it is momentarily full. The distinction matters: 0 alone
// means "retry", so folding a permanent failure into a 0 return turns the
// caller's retry loop into an endless spin. Callers must stop on an error.
// The count is good with an error too: those frames were sent.
type TxBackend interface {
	SendBatch(frames [][]byte) (int, error)
	Close() error
}

// RxBackend receives frames. Recv invokes fn once per received frame and returns
// the number delivered (0 = nothing available right now). The frame passed to fn
// is only valid for the duration of the call — copy it to retain. Recv may block
// briefly (a receive timeout) or return immediately, depending on the backend.
//
// rxNanos is when the frame ARRIVED, in unix nanoseconds, or 0 if the backend
// cannot say. It exists because backends deliver in batches: AF_PACKET hands
// over a whole ring block once it fills or its retire timer fires, so a frame
// can reach fn milliseconds after it landed. A sink that read its own clock
// instead would report that batching delay as latency, which on a veth measured
// 1.4 ms against a true delay of tens of microseconds.
type RxBackend interface {
	Recv(fn func(frame []byte, rxNanos int64)) int
	Close() error
}
