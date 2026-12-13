package appstate

// ReceivedFile is a received file, verified and decrypted, kept in RAM
// until the user answers its question: save or cancel. The list belongs
// to the application, never to a room or a connection: a network loss, a
// reconnection or closing the room leaves it untouched. While it is not
// empty no new file offer is shown.
type ReceivedFile struct {
	ID   uint64
	Name string
	From string
	Data []byte
}

// AddReceivedFile appends a verified file to the files waiting for an answer.
func (s *State) AddReceivedFile(name, from string, data []byte) {
	s.receivedMu.Lock()
	s.receivedSeq++
	s.receivedFiles = append(s.receivedFiles, &ReceivedFile{ID: s.receivedSeq, Name: name, From: from, Data: data})
	s.receivedMu.Unlock()
	s.notifyReceivedFiles()
}

// ReceivedFiles returns the files still to save, oldest first.
func (s *State) ReceivedFiles() []*ReceivedFile {
	s.receivedMu.Lock()
	defer s.receivedMu.Unlock()
	return append([]*ReceivedFile(nil), s.receivedFiles...)
}

// NextReceivedFileToAsk returns the oldest file waiting and marks its
// question open, nil if none waits or a question is already open (EndAsk
// closes it).
func (s *State) NextReceivedFileToAsk() *ReceivedFile {
	s.receivedMu.Lock()
	defer s.receivedMu.Unlock()
	if s.recvAsking || len(s.receivedFiles) == 0 {
		return nil
	}
	s.recvAsking = true
	return s.receivedFiles[0]
}

// EndAsk records that the open question got its final answer: the file
// was saved or cancelled.
func (s *State) EndAsk() {
	s.receivedMu.Lock()
	s.recvAsking = false
	s.receivedMu.Unlock()
}

// HasReceivedFiles reports whether a received file waits for its answer.
func (s *State) HasReceivedFiles() bool {
	s.receivedMu.Lock()
	defer s.receivedMu.Unlock()
	return len(s.receivedFiles) > 0
}

// SetOnReceivedCleared sets the callback run after ClearReceivedFiles,
// which closes the open question.
func (s *State) SetOnReceivedCleared(fn func()) {
	s.receivedMu.Lock()
	s.onReceivedCleared = fn
	s.receivedMu.Unlock()
}

// DropReceivedFile removes a file from the list and zeroes its content.
func (s *State) DropReceivedFile(id uint64) {
	s.receivedMu.Lock()
	for i, rf := range s.receivedFiles {
		if rf.ID == id {
			clear(rf.Data)
			rf.Data = nil
			s.receivedFiles = append(s.receivedFiles[:i], s.receivedFiles[i+1:]...)
			break
		}
	}
	s.receivedMu.Unlock()
	s.notifyReceivedFiles()
}

// ClearReceivedFiles zeroes and drops every file still to save.
func (s *State) ClearReceivedFiles() {
	s.receivedMu.Lock()
	for _, rf := range s.receivedFiles {
		clear(rf.Data)
		rf.Data = nil
	}
	s.receivedFiles = nil
	s.recvAsking = false
	cleared := s.onReceivedCleared
	s.receivedMu.Unlock()
	s.notifyReceivedFiles()
	if cleared != nil {
		cleared()
	}
}

// SetOnFileProgress sets the Files page's subscriber to the progress of
// any transfer, of every room, open now or later (FireFileProgress, set
// as every room's OnFileProgress); nil removes it.
func (s *State) SetOnFileProgress(fn func()) {
	s.receivedMu.Lock()
	s.onFileProgress = fn
	s.receivedMu.Unlock()
}

// FireFileProgress notifies the Files page of a transfer's progress.
func (s *State) FireFileProgress() {
	s.receivedMu.Lock()
	fn := s.onFileProgress
	s.receivedMu.Unlock()
	if fn != nil {
		fn()
	}
}

// SetOnReceivedFilesChanged sets the Files page's subscriber, called after
// every change of the list, nil to remove it.
func (s *State) SetOnReceivedFilesChanged(fn func()) {
	s.receivedMu.Lock()
	s.onReceivedChanged = fn
	s.receivedMu.Unlock()
}

// SetOnReceivedFilesIndicator sets the navigation bar's subscriber (the
// indicator on the File button), called after every change of the list.
func (s *State) SetOnReceivedFilesIndicator(fn func()) {
	s.receivedMu.Lock()
	s.onReceivedIndicator = fn
	s.receivedMu.Unlock()
}

func (s *State) notifyReceivedFiles() {
	s.receivedMu.Lock()
	page, indicator := s.onReceivedChanged, s.onReceivedIndicator
	s.receivedMu.Unlock()
	if page != nil {
		page()
	}
	if indicator != nil {
		indicator()
	}
}
