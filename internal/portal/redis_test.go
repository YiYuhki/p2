package portal

import (
	"context"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func TestRedisTicketsAndCodes(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	prefix := "test-" + uuid.NewString()[:8]

	tk := NewRedisTickets(rdb, prefix)
	ticket, err := tk.Issue(ctx, "att-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := tk.Redeem(ctx, ticket); err != nil || id != "att-1" {
		t.Fatalf("redeem: %q %v", id, err)
	}
	if _, err := tk.Redeem(ctx, ticket); err != ErrTicketInvalid {
		t.Fatalf("ticket reuse: %v", err)
	}

	codes := NewRedisCodes(rdb, prefix)
	email := "u@example.com"
	if ok, err := codes.Put(ctx, email, "111111", time.Minute, time.Minute); !ok || err != nil {
		t.Fatalf("put: %v %v", ok, err)
	}
	if ok, _ := codes.Put(ctx, email, "222222", time.Minute, time.Minute); ok {
		t.Fatal("resend throttle not applied")
	}
	if ok, _ := codes.Check(ctx, email, "000000", 3); ok {
		t.Fatal("wrong code accepted")
	}
	if ok, _ := codes.Check(ctx, email, "111111", 3); !ok {
		t.Fatal("right code rejected")
	}
	if ok, _ := codes.Check(ctx, email, "111111", 3); ok {
		t.Fatal("code reused")
	}

	email2 := "v@example.com"
	codes.Put(ctx, email2, "333333", time.Minute, time.Minute)
	for i := 0; i < 3; i++ {
		codes.Check(ctx, email2, "000000", 3)
	}
	if ok, _ := codes.Check(ctx, email2, "333333", 3); ok {
		t.Fatal("code survived max attempts")
	}
	rdb.Del(ctx, prefix+":otp:"+hashKey(email), prefix+":otp:rl:"+hashKey(email),
		prefix+":otp:"+hashKey(email2), prefix+":otp:rl:"+hashKey(email2))
}

// TestRedisCodesAtomic: parallel wrong guesses must not exceed the attempt
// budget, and a miss must neither recreate a destroyed code nor drop its TTL.
func TestRedisCodesAtomic(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	prefix := "test-" + uuid.NewString()[:8]
	codes := NewRedisCodes(rdb, prefix)
	email := "w@example.com"
	key := prefix + ":otp:" + hashKey(email)
	defer rdb.Del(ctx, key, prefix+":otp:rl:"+hashKey(email))

	if ok, err := codes.Put(ctx, email, "123456", time.Minute, time.Millisecond); !ok || err != nil {
		t.Fatalf("put: %v %v", ok, err)
	}
	codes.Check(ctx, email, "000000", 5)
	if ttl := rdb.TTL(ctx, key).Val(); ttl <= 0 {
		t.Fatalf("TTL lost after a miss: %v", ttl)
	}

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes.Check(ctx, email, "999999", 5)
		}()
	}
	wg.Wait()
	if n := rdb.Exists(ctx, key).Val(); n != 0 {
		t.Fatal("code survived (or was recreated after) the attempt budget")
	}
	if ok, _ := codes.Check(ctx, email, "123456", 5); ok {
		t.Fatal("right code accepted after the budget was exhausted")
	}
	if n := rdb.Exists(ctx, key).Val(); n != 0 {
		t.Fatal("check recreated a destroyed key")
	}
}

// Regression (redis store): the OTP failure lockout persists across resends.
func TestRedisCodesLockoutAcrossResends(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	codes := NewRedisCodes(rdb, "test-"+uuid.NewString()[:8])
	email := "lock@example.com"
	put := func() {
		t.Helper()
		for i := 0; i < 50; i++ {
			if ok, err := codes.Put(ctx, email, "123456", time.Minute, time.Millisecond); err != nil {
				t.Fatal(err)
			} else if ok {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Fatal("could not issue a code")
	}
	for i := 0; i < otpLockPerClient; i++ {
		put()
		codes.CheckFrom(ctx, email, "198.51.100.1", "000000", 3)
	}
	put()
	if ok, _ := codes.CheckFrom(ctx, email, "198.51.100.1", "123456", 3); ok {
		t.Fatal("locked-out client accepted")
	}
	if ok, _ := codes.CheckFrom(ctx, email, "203.0.113.5", "123456", 3); !ok {
		t.Fatal("other client must not be locked out")
	}
}

// Regression (L4, redis store): reaching the per-address failure limit locked
// every client out for an hour, so anyone could lock the real recipient out.
// Only networks that failed themselves are refused; code issuance slows down.
func TestRedisCodesAddressLockSparesCleanClient(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	prefix := "test-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		keys, _ := rdb.Keys(ctx, prefix+":*").Result()
		if len(keys) > 0 {
			rdb.Del(ctx, keys...)
		}
	})
	codes := NewRedisCodes(rdb, prefix)
	email := "victim@example.com"
	for i := 0; i < otpLockPerAddress; i++ {
		rdb.Del(ctx, codes.prefix+"rl:"+hashKey(email)) // skip the resend throttle
		if ok, err := codes.Put(ctx, email, "123456", time.Minute, time.Minute); err != nil || !ok {
			t.Fatalf("put %d: %v %v", i, ok, err)
		}
		codes.CheckFrom(ctx, email, "2001:db8:"+strconv.Itoa(i)+"::/64", "000000", 99)
	}
	rdb.Del(ctx, codes.prefix+"rl:"+hashKey(email))
	if ok, err := codes.Put(ctx, email, "123456", time.Minute, time.Millisecond); err != nil || !ok {
		t.Fatalf("put after lock: %v %v", ok, err)
	}
	if ok, _ := codes.CheckFrom(ctx, email, "2001:db8:3::/64", "123456", 99); ok {
		t.Fatal("network that failed must stay locked out")
	}
	if ok, _ := codes.CheckFrom(ctx, email, "198.51.100.20", "123456", 99); !ok {
		t.Fatal("clean network must still log in with the right code")
	}
	if ttl := rdb.TTL(ctx, codes.prefix+"rl:"+hashKey(email)).Val(); ttl < otpLockedResendAfter-time.Minute {
		t.Fatalf("locked address resend throttle = %v, want ~%v", ttl, otpLockedResendAfter)
	}
}
