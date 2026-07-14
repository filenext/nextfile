package services

import (
	"errors"
	"strings"

	"github.com/filenext/nextfile/internal/models"
	"github.com/filenext/nextfile/internal/storage"
	"gorm.io/gorm"
)

type UserProvisionService struct {
	DB      *gorm.DB
	Manager *storage.Manager
}

func NewUserProvisionService(db *gorm.DB, manager *storage.Manager) *UserProvisionService {
	return &UserProvisionService{DB: db, Manager: manager}
}

func UserHomePath(username string) string {
	safe := strings.TrimSpace(username)
	if safe == "" {
		safe = "user"
	}
	safe = strings.ReplaceAll(safe, "/", "_")
	safe = strings.ReplaceAll(safe, "\\", "_")
	return storage.NormalizeVirtual("/" + safe)
}

func (s *UserProvisionService) DefaultLocalStorage() (*models.Storage, error) {
	var st models.Storage
	err := s.DB.Where("enabled = ? AND driver IN ?", 1, []string{"local", ""}).
		Order("id asc").First(&st).Error
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *UserProvisionService) ProvisionUser(user models.User) error {
	if user.IsAdmin() {
		return nil
	}
	st, err := s.DefaultLocalStorage()
	if err != nil {
		return nil
	}
	homePath := UserHomePath(user.Username)

	var mount models.StorageMount
	err = s.DB.Where("storage_id = ? AND principal_type = ? AND principal_id = ?",
		st.ID, "user", user.ID).First(&mount).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		mount = models.StorageMount{
			StorageID:     st.ID,
			PrincipalType: "user",
			PrincipalID:   user.ID,
			RootPath:      homePath,
			PermMask:      PermEditor,
		}
		if err := s.DB.Create(&mount).Error; err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	driver, err := s.Manager.DriverFor(st)
	if err != nil {
		return err
	}
	if err := driver.MkdirAll(homePath); err != nil && !errors.Is(err, storage.ErrExists) {
		return err
	}
	return nil
}

func (s *UserProvisionService) EnsureAllUsers() error {
	var users []models.User
	if err := s.DB.Where("role NOT IN ?", []string{models.RoleAdmin, models.RoleSuperAdmin}).Find(&users).Error; err != nil {
		return err
	}
	for _, u := range users {
		if err := s.ProvisionUser(u); err != nil {
			return err
		}
	}
	return nil
}
